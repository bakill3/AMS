<?php

declare(strict_types=1);

namespace Deost\Ams\Federation;

use Deost\Ams\Http\HttpError;
use Deost\Ams\Http\Request;
use Deost\Ams\Mls\SuitePolicy;
use Deost\Ams\Repository\DeviceRepository;
use Deost\Ams\Repository\UserRepository;
use Deost\Ams\Support\RateLimiter;
use Deost\Ams\Transparency\MerkleTree;
use Deost\Ams\Transparency\TransparencyLog;

/**
 * Talking to other AMS servers.
 *
 * A server is identified by its host name and authenticated by its transparency log
 * key: the same Ed25519 key that signs tree heads signs the server document at
 * /.well-known/ams and every server-to-server request. The key is pinned on first
 * contact, like a witness pins a log, so a peer cannot change identity without every
 * server that knew it noticing. Looking a remote user up returns their keys and devices
 * together with the remote log's head, inclusion proofs for the entries that bind those
 * keys, and a consistency proof from the last head this server saw. All of it is checked
 * here before anything is handed to a client.
 */
final class Federation
{
    public const DOC_CONTEXT = 'ams:server-doc:v1:';
    public const S2S_CONTEXT = 'ams:s2s:v1:';
    public const CLOCK_SKEW_SECONDS = 300;
    /**
     * A known peer's document is cached for ten minutes, so an honest peer costs about one
     * fetch per window. These bound how often a stranger can make this server fetch one:
     * per named host whoever asks, and per address for hosts not yet pinned.
     */
    public const DOC_FETCHES_PER_HOST = 20;
    public const FIRST_CONTACTS_PER_ADDRESS = 30;
    public const FETCH_WINDOW = 600;
    /**
     * User lookups one peer may make per minute. A lookup returns keys and device labels,
     * so without a limit a peer could walk the user list. Each account on a peer may look
     * up 30 addresses a minute at its own server, so this allows a few busy accounts.
     */
    public const USER_LOOKUPS_PER_PEER = 120;

    private readonly RateLimiter $limiter;

    public function __construct(
        private readonly ?string $host,
        private readonly TransparencyLog $log,
        private readonly SuitePolicy $policy,
        private readonly UserRepository $users,
        private readonly DeviceRepository $devices,
        private readonly Peers $peers,
        private readonly Transport $transport,
        private readonly \Redis $redis,
        private readonly bool $allowPlainHttp = false,
    ) {
        $this->limiter = new RateLimiter($redis);
    }

    public function enabled(): bool
    {
        return $this->host !== null;
    }

    public function host(): string
    {
        return $this->host ?? throw new HttpError(404, 'Federation is not configured on this server (AMS_HOST).');
    }

    /**
     * The signed server document served at /.well-known/ams.
     *
     * @return array<string, mixed>
     */
    public function document(): array
    {
        $body = [
            'v' => 1,
            'host' => $this->host(),
            'log_public_key' => base64_encode($this->log->publicKey()),
            'ciphersuites' => $this->policy->allowed,
            'endpoints' => ['users' => '/api/federation/users/{username}'],
        ];

        return $body + ['signature' => base64_encode($this->log->sign(self::DOC_CONTEXT . self::canonical($body)))];
    }

    /** @param array<string, mixed> $body */
    private static function canonical(array $body): string
    {
        ksort($body);

        return json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    }

    /* ----------------------------------------------------------------------- */
    /* Outgoing                                                                 */
    /* ----------------------------------------------------------------------- */

    private function origin(string $host): string
    {
        return ($this->allowPlainHttp ? 'http' : 'https') . '://' . $host;
    }

    /**
     * Headers that let the peer verify this request came from this server.
     *
     * @return array<string, string>
     */
    public function sign(string $method, string $path, string $body = ''): array
    {
        $timestamp = (string) time();
        $nonce = bin2hex(random_bytes(16));

        return [
            'AMS-Server' => $this->host(),
            'AMS-Timestamp' => $timestamp,
            'AMS-Nonce' => $nonce,
            'AMS-Signature' => base64_encode($this->log->sign(self::signedMessage($this->host(), $method, $path, $timestamp, $nonce, $body))),
        ];
    }

    /**
     * A signed JSON POST to a pinned peer. Returns the HTTP status and raw body; a
     * transport failure surfaces as a FederationException.
     *
     * @param array<string, mixed> $body
     * @return array{status: int, body: string}
     */
    public function post(string $host, string $path, array $body): array
    {
        $host = self::validHost($host);
        if ($host === $this->host()) {
            throw new FederationException('A server does not federate with itself.');
        }
        $this->peer($host);
        $json = json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);

        return $this->transport->request('POST', $this->origin($host) . $path, $this->sign('POST', $path, $json) + ['Content-Type' => 'application/json'], $json);
    }

    private static function signedMessage(string $host, string $method, string $path, string $timestamp, string $nonce, string $body): string
    {
        return self::S2S_CONTEXT . $host . "\n" . strtoupper($method) . "\n" . $path . "\n" . $timestamp . "\n" . $nonce . "\n" . hash('sha256', $body);
    }

    /**
     * Fetch and verify a peer's server document, pinning its log key the first time.
     *
     * @return array{host: string, log_public_key: non-empty-string, tree_size: int, root_hash: ?string}
     */
    public function peer(string $host): array
    {
        $host = self::validHost($host);
        $known = $this->peers->find($host);
        if ($known !== null && $this->redis->exists("ams:fed:doc:{$host}") === 1) {
            return $known;
        }
        if (!$this->limiter->attempt("fed-doc:{$host}", self::DOC_FETCHES_PER_HOST, self::FETCH_WINDOW)) {
            throw new FederationException("{$host} was looked up too often; try again in a few minutes.");
        }
        $res = $this->transport->request('GET', $this->origin($host) . '/.well-known/ams');
        if ($res['status'] !== 200) {
            throw new FederationException("{$host} does not answer as an AMS server (HTTP {$res['status']}).");
        }
        $doc = json_decode($res['body'], true);
        if (!is_array($doc) || ($doc['host'] ?? null) !== $host || !is_string($doc['log_public_key'] ?? null) || !is_string($doc['signature'] ?? null)) {
            throw new FederationException("{$host} served a malformed server document.");
        }
        $key = base64_decode($doc['log_public_key'], true);
        $signature = base64_decode($doc['signature'], true);
        if ($key === false || strlen($key) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES || $signature === false || $signature === '') {
            throw new FederationException("{$host} served a malformed server document.");
        }
        $body = $doc;
        unset($body['signature']);
        if (!sodium_crypto_sign_verify_detached($signature, self::DOC_CONTEXT . self::canonical($body), $key)) {
            throw new FederationException("The server document of {$host} is not signed by the key it names.");
        }
        if ($known !== null && !hash_equals($known['log_public_key'], $key)) {
            throw new FederationException("{$host} now presents a different log key than the one pinned here. Refusing until an operator clears the pin.");
        }
        if ($known === null) {
            $this->peers->pin($host, $key);
            $known = $this->peers->find($host) ?? throw new \RuntimeException('Pin failed.');
        }
        $this->redis->set("ams:fed:doc:{$host}", '1', ['ex' => 600]);

        return $known;
    }

    /**
     * Who is `username@host`, as that server's transparency log vouches for them.
     *
     * @return array{address: string, host: string, user: array<string, mixed>, devices: list<array<string, mixed>>, log: array{tree_size: int, root_hash: string}}
     */
    public function lookup(string $address): array
    {
        [$username, $host] = self::splitAddress($address);
        if ($host === $this->host) {
            throw new FederationException('That address is on this server; look it up locally.');
        }
        $peer = $this->peer($host);
        $path = '/api/federation/users/' . rawurlencode($username) . '?since=' . $peer['tree_size'];
        $res = $this->transport->request('GET', $this->origin($host) . $path, $this->sign('GET', $path));
        if ($res['status'] === 404) {
            throw new FederationException("No one called {$username} on {$host}.");
        }
        if ($res['status'] !== 200) {
            throw new FederationException("{$host} refused the lookup (HTTP {$res['status']}).");
        }
        $data = json_decode($res['body'], true);
        if (!is_array($data) || !is_array($data['user'] ?? null) || !is_array($data['devices'] ?? null) || !is_array($data['head'] ?? null) || !is_array($data['entries'] ?? null) || !is_array($data['consistency'] ?? null)) {
            throw new FederationException("{$host} answered the lookup with a malformed body.");
        }
        $head = $this->verifiedHead($peer, $data['head'], array_values($data['consistency']));
        $user = $data['user'];
        if (($user['username'] ?? null) !== $username || !is_string($user['box_public'] ?? null) || !is_string($user['sign_public'] ?? null)) {
            throw new FederationException("{$host} answered about a different user.");
        }

        // Replay the user's log entries, each proven to be in the tree the head commits
        // to, and require that what they say matches what the server claims now.
        $identity = null;
        $boundDevices = [];
        foreach ($data['entries'] as $entry) {
            if (!is_array($entry) || !is_int($entry['index'] ?? null) || !is_string($entry['payload'] ?? null) || !is_array($entry['proof'] ?? null)) {
                throw new FederationException("{$host} served a malformed log entry.");
            }
            $proof = array_values(array_map(static fn ($p) => is_string($p) ? (string) hex2bin($p) : '', $entry['proof']));
            if (!MerkleTree::verifyInclusion(MerkleTree::leafHash($entry['payload']), $entry['index'], $head['tree_size'], $proof, (string) hex2bin($head['root_hash']))) {
                throw new FederationException("{$host} served a log entry that is not in its tree.");
            }
            $payload = json_decode($entry['payload'], true);
            if (!is_array($payload) || ($payload['username'] ?? null) !== $username) {
                throw new FederationException("{$host} served a log entry for someone else.");
            }
            // match compares strictly; a switch would take `"type": true` for 'identity'. A type
            // the log does not have is refused rather than skipped (internal review 2, finding 4).
            match ($payload['type'] ?? null) {
                'identity' => $identity = $payload,
                'device' => $boundDevices[(string) ($payload['device_id'] ?? '')] = (string) ($payload['mls_signature_public'] ?? ''),
                'device-revoked' => $boundDevices = array_diff_key($boundDevices, [(string) ($payload['device_id'] ?? '') => true]),
                default => throw new FederationException("{$host} served a log entry of an unknown type."),
            };
        }
        if ($identity === null) {
            throw new FederationException("{$host} has no identity entry for {$username} in its log.");
        }
        if ($identity['box_public'] !== $user['box_public'] || $identity['sign_public'] !== $user['sign_public']) {
            throw new FederationException("{$host} claims keys for {$username} that its log does not vouch for.");
        }
        $devices = [];
        foreach ($data['devices'] as $device) {
            if (!is_array($device) || !is_string($device['device_id'] ?? null) || !is_string($device['mls_signature_public'] ?? null)) {
                throw new FederationException("{$host} served a malformed device.");
            }
            if (($boundDevices[$device['device_id']] ?? null) !== $device['mls_signature_public']) {
                throw new FederationException("{$host} lists a device for {$username} that its log does not vouch for.");
            }
            $devices[] = ['device_id' => $device['device_id'], 'mls_signature_public' => $device['mls_signature_public'], 'label' => is_string($device['label'] ?? null) ? $device['label'] : ''];
        }

        return [
            'address' => "{$username}@{$host}",
            'host' => $host,
            'user' => ['username' => $username, 'display_name' => is_string($user['display_name'] ?? null) ? $user['display_name'] : $username, 'box_public' => $user['box_public'], 'sign_public' => $user['sign_public']],
            'devices' => $devices,
            'log' => ['tree_size' => $head['tree_size'], 'root_hash' => $head['root_hash']],
        ];
    }

    /**
     * Check a head against the pinned key and the last head seen, then remember it.
     *
     * @param array{host: string, log_public_key: non-empty-string, tree_size: int, root_hash: ?string} $peer
     * @param array<string, mixed> $head
     * @param list<mixed> $consistency
     * @return array{tree_size: int, root_hash: string}
     */
    private function verifiedHead(array $peer, array $head, array $consistency): array
    {
        $size = $head['tree_size'] ?? null;
        $root = $head['root_hash'] ?? null;
        $timestamp = $head['timestamp'] ?? null;
        $signature = is_string($head['signature'] ?? null) ? base64_decode($head['signature'], true) : false;
        if (!is_int($size) || !is_string($root) || !is_int($timestamp) || $signature === false || $signature === '' || !ctype_xdigit($root) || strlen($root) !== 64) {
            throw new FederationException("{$peer['host']} served a malformed tree head.");
        }
        if (!sodium_crypto_sign_verify_detached($signature, TransparencyLog::headMessage($size, $root, $timestamp), $peer['log_public_key'])) {
            throw new FederationException("The tree head of {$peer['host']} is not signed by its pinned log key.");
        }
        if ($size < $peer['tree_size']) {
            throw new FederationException("The log of {$peer['host']} shrank from {$peer['tree_size']} to {$size} entries.");
        }
        if ($peer['tree_size'] > 0 && $peer['root_hash'] !== null) {
            $proof = array_map(static fn ($p) => is_string($p) ? (string) hex2bin($p) : '', $consistency);
            if (!MerkleTree::verifyConsistency($peer['tree_size'], $size, (string) hex2bin($peer['root_hash']), (string) hex2bin($root), $proof)) {
                throw new FederationException("The log of {$peer['host']} no longer extends the history it showed before.");
            }
        }
        $this->peers->advance($peer['host'], $size, $root);

        return ['tree_size' => $size, 'root_hash' => $root];
    }

    /* ----------------------------------------------------------------------- */
    /* Incoming                                                                 */
    /* ----------------------------------------------------------------------- */

    /** Verify that a request was signed by the server it names. Returns that host. */
    public function authenticate(Request $request): string
    {
        $this->host();
        $host = $request->header('AMS-Server');
        $timestamp = $request->header('AMS-Timestamp');
        $nonce = $request->header('AMS-Nonce');
        $signature = $request->header('AMS-Signature');
        if ($host === null || $timestamp === null || $nonce === null || $signature === null || !ctype_digit($timestamp) || preg_match('/^[0-9a-f]{32}$/', $nonce) !== 1) {
            throw new HttpError(401, 'This endpoint is for other AMS servers; sign the request.');
        }
        if (abs(time() - (int) $timestamp) > self::CLOCK_SKEW_SECONDS) {
            throw new HttpError(401, 'The request timestamp is too far from this server\'s clock.');
        }
        try {
            $host = self::validHost($host);
            if ($host === $this->host) {
                throw new FederationException('A server does not federate with itself.');
            }
            // Before a host is pinned, the request is from nobody this server knows.
            if ($this->peers->find($host) === null
                && !$this->limiter->attempt('fed-first:' . $request->ip(), self::FIRST_CONTACTS_PER_ADDRESS, self::FETCH_WINDOW)) {
                throw new HttpError(429, 'Too many first contacts from this address; try again in a few minutes.');
            }
            $peer = $this->peer($host);
        } catch (FederationException $e) {
            throw new HttpError(401, $e->getMessage());
        }
        $raw = base64_decode($signature, true);
        if ($raw === false || $raw === '' || !sodium_crypto_sign_verify_detached($raw, self::signedMessage($host, $request->method, $request->path . ($request->rawQuery() !== '' ? '?' . $request->rawQuery() : ''), $timestamp, $nonce, $request->body()), $peer['log_public_key'])) {
            throw new HttpError(401, 'The request signature does not verify under the pinned key of ' . $host . '.');
        }
        // Each nonce is good once per peer, within the clock window.
        if ($this->redis->set("ams:fed:seen:{$host}:{$nonce}", '1', ['nx', 'ex' => 2 * self::CLOCK_SKEW_SECONDS]) !== true) {
            throw new HttpError(401, 'That request was already seen.');
        }

        return $host;
    }

    /**
     * What this server tells a peer about one of its users: keys, active devices, the
     * head, the entries that bind those keys, and a consistency proof from `since`.
     * `$peer` is the authenticated host asking; its lookups are counted, misses included.
     *
     * @return array<string, mixed>
     */
    public function describeUser(string $username, int $since, ?string $peer = null): array
    {
        if ($peer !== null && !$this->limiter->attempt("fed-user:{$peer}", self::USER_LOOKUPS_PER_PEER, 60)) {
            throw new HttpError(429, 'Too many user lookups from this server; try again in a minute.');
        }
        $user = $this->users->findByUsername($username) ?? throw new HttpError(404, 'No such user here.');
        $head = $this->log->head();
        if ($since < 0 || $since > $head['tree_size']) {
            throw new HttpError(422, 'since must not exceed the current tree size.');
        }

        return [
            'user' => ['username' => $user['username'], 'display_name' => $user['display_name'], 'box_public' => $user['box_public'], 'sign_public' => $user['sign_public']],
            'devices' => array_values(array_map(static fn (array $d) => ['device_id' => $d['device_id'], 'mls_signature_public' => $d['mls_signature_public'], 'label' => $d['label']], $this->devices->forUsers([(int) $user['id']]))),
            'head' => $head,
            'entries' => $this->log->entriesFor((int) $user['id']),
            'consistency' => $since > 0 && $since < $head['tree_size'] ? $this->log->consistency($since) : [],
        ];
    }

    /* ----------------------------------------------------------------------- */
    /* Addresses                                                                */
    /* ----------------------------------------------------------------------- */

    /** @return array{0: string, 1: string} username, host */
    public static function splitAddress(string $address): array
    {
        $address = strtolower(trim($address));
        if (preg_match('/^([a-z0-9_]{3,24})@([a-z0-9.-]+(?::\d{2,5})?)$/', $address, $m) !== 1) {
            throw new FederationException('A remote address looks like name@server.example.');
        }

        return [$m[1], self::validHost($m[2])];
    }

    public static function validHost(string $host): string
    {
        $host = strtolower(trim($host));
        if ($host === '' || strlen($host) > 253 || preg_match('/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:\d{2,5})?$/', $host) !== 1) {
            throw new FederationException('That is not a valid server name.');
        }

        return $host;
    }
}
