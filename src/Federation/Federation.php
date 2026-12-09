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
use Deost\Ams\Transparency\Witness;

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
 *
 * When a peer's document lists log witnesses, its heads are held to the rule browsers
 * apply to their own server's log: the witness set is pinned and may only grow, and a
 * majority of it must have cosigned a head the served one consistently extends. A peer
 * that shows two servers different histories then needs the witnesses to sign both.
 */
final class Federation
{
    public const DOC_CONTEXT = 'ams:server-doc:v1:';
    /** v2 signs the receiving host too, so a request meant for one peer fails at every other. */
    public const S2S_CONTEXT = 'ams:s2s:v2:';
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
    /**
     * Before trusting a lookup, this server reads every leaf of the peer's log it has not
     * read yet (LOG_PAGE leaves per request, at most LOG_PAGES_PER_LOOKUP requests per
     * lookup; a longer backlog carries over to the next lookup). A peer serves at most
     * LOG_PAGES_PER_PEER pages a minute to any one server.
     */
    public const LOG_PAGE = 500;
    public const LOG_PAGES_PER_LOOKUP = 20;
    public const LOG_PAGES_PER_PEER = 600;
    /** Log witnesses a server document may list (the pins hold 32 bytes each in 2 KiB). */
    public const MAX_WITNESSES = 64;
    /** Attempts at a lookup whose peer log another lookup is reading at the same time. */
    private const LOOKUP_ATTEMPTS = 3;
    /**
     * How long a verified answer serves other users of this server. Members of one group
     * ask about the same people, and the peer counts every lookup against this server.
     */
    public const LOOKUP_CACHE_SECONDS = 30;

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
        private readonly int $logPagesPerLookup = self::LOG_PAGES_PER_LOOKUP,
        /** @var array<string, list<string>> per peer host, raw witness keys this operator trusts for its log */
        private readonly array $trustedWitnesses = [],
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
            'witness_keys' => $this->log->witnessKeys(),
            'endpoints' => ['users' => '/api/federation/users/{username}', 'log' => '/api/federation/log'],
        ];

        return $body + ['signature' => base64_encode($this->log->sign(self::DOC_CONTEXT . self::canonical($body)))];
    }

    /** @param array<string, mixed> $body */
    private static function canonical(array $body): string
    {
        ksort($body);

        return json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    }

    // Outgoing.

    private function origin(string $host): string
    {
        return ($this->allowPlainHttp ? 'http' : 'https') . '://' . $host;
    }

    /**
     * Headers that let `$to` verify this request came from this server and was meant
     * for it.
     *
     * @return array<string, string>
     */
    public function sign(string $to, string $method, string $path, string $body = ''): array
    {
        $timestamp = (string) time();
        $nonce = bin2hex(random_bytes(16));

        return [
            'AMS-Server' => $this->host(),
            'AMS-Timestamp' => $timestamp,
            'AMS-Nonce' => $nonce,
            'AMS-Signature' => base64_encode($this->log->sign(self::signedMessage($this->host(), self::validHost($to), $method, $path, $timestamp, $nonce, $body))),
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

        return $this->transport->request('POST', $this->origin($host) . $path, $this->sign($host, 'POST', $path, $json) + ['Content-Type' => 'application/json'], $json);
    }

    private static function signedMessage(string $from, string $to, string $method, string $path, string $timestamp, string $nonce, string $body): string
    {
        return self::S2S_CONTEXT . $from . "\n" . $to . "\n" . strtoupper($method) . "\n" . $path . "\n" . $timestamp . "\n" . $nonce . "\n" . hash('sha256', $body);
    }

    /**
     * Fetch and verify a peer's server document, pinning its log key the first time.
     *
     * @return array{host: string, log_public_key: non-empty-string, tree_size: int, root_hash: ?string, witnesses: list<string>}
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
        ['key' => $key, 'witnesses' => $listed] = $this->fetchDocument($host);
        if ($known !== null && !hash_equals($known['log_public_key'], $key)) {
            throw new FederationException("{$host} now presents a different log key than the one pinned here. Refusing until an operator clears the pin.");
        }
        foreach ($known['witnesses'] ?? [] as $pinned) {
            if (!in_array($pinned, $listed, true)) {
                throw new FederationException("{$host} no longer lists log witness " . substr(base64_encode($pinned), 0, 12) . '…, which it listed before. Refusing until an operator clears the pin.');
            }
        }
        if ($known === null) {
            $this->peers->pin($host, $key);
        }
        if ($known === null || count($listed) !== count($known['witnesses'])) {
            $this->peers->pinWitnesses($host, $listed);
        }
        $known = $this->peers->find($host) ?? throw new \RuntimeException('Pin failed.');
        $this->redis->set("ams:fed:doc:{$host}", '1', ['ex' => 600]);

        return $known;
    }

    /**
     * The log key and log witnesses a host's server document names, once the document is
     * shown to be signed by that key. Comparing them with the pins is up to the caller.
     *
     * @return array{key: non-empty-string, witnesses: list<string>}
     */
    private function fetchDocument(string $host): array
    {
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

        return ['key' => $key, 'witnesses' => self::witnessKeys($host, $doc['witness_keys'] ?? [])];
    }

    /**
     * The raw keys of a document's witness_keys list. Servers from before witnesses were
     * published send none.
     *
     * @return list<string>
     */
    private static function witnessKeys(string $host, mixed $listed): array
    {
        if (!is_array($listed) || !array_is_list($listed) || count($listed) > self::MAX_WITNESSES) {
            throw new FederationException("{$host} served a malformed list of log witnesses.");
        }
        $keys = [];
        foreach ($listed as $encoded) {
            $key = is_string($encoded) ? base64_decode($encoded, true) : false;
            if ($key === false || strlen($key) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
                throw new FederationException("{$host} served a malformed list of log witnesses.");
            }
            $keys[] = $key;
        }

        return array_values(array_unique($keys));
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
        // Lookups on this server that overlap can read the peer's log to different heads; the
        // one that stored the shorter stretch sees counts for more leaves than its answer and
        // starts again from the newer head. Every attempt is verified from scratch.
        try {
            for ($attempt = 1; ; $attempt++) {
                $found = $this->lookupOnce($username, $host);
                if ($found !== null) {
                    return $found;
                }
                if ($attempt === self::LOOKUP_ATTEMPTS) {
                    throw new FederationException("The log of {$host} kept changing while it was being read; try again.");
                }
            }
        } catch (FederationException $e) {
            // A refusal may be a changed key, a failed witness check or a split view: answers
            // cached before it must not outlive it.
            $this->redis->incr("ams:fed:found-gen:{$host}");
            throw $e;
        }
    }

    /**
     * lookup(), answered from a verified lookup of the same address in the last
     * LOOKUP_CACHE_SECONDS when there is one and `$mayUseCache`. For showing people; adding
     * devices to a group asks the peer afresh. A refused lookup of the host drops its
     * cached answers. The caller allows the cache only for someone who already shares a
     * conversation with the person: a cached answer comes back faster, and to anyone else
     * that would tell that somebody on this server looked the person up.
     *
     * @return array{address: string, host: string, user: array<string, mixed>, devices: list<array<string, mixed>>, log: array{tree_size: int, root_hash: string}}
     */
    public function recentLookup(string $address, bool $mayUseCache, ?callable $beforeAsking = null): array
    {
        [$username, $host] = self::splitAddress($address);
        $generation = (int) $this->redis->get("ams:fed:found-gen:{$host}");
        $key = "ams:fed:found:{$host}:{$generation}:{$username}";
        $cached = $mayUseCache ? $this->redis->get($key) : false;
        if (is_string($cached)) {
            /** @var array{address: string, host: string, user: array<string, mixed>, devices: list<array<string, mixed>>, log: array{tree_size: int, root_hash: string}} */
            return json_decode($cached, true, 16, JSON_THROW_ON_ERROR);
        }
        if ($beforeAsking !== null) {
            $beforeAsking();
        }
        $found = $this->lookup("{$username}@{$host}");
        $this->redis->set($key, json_encode($found, JSON_THROW_ON_ERROR), ['ex' => self::LOOKUP_CACHE_SECONDS]);

        return $found;
    }

    /**
     * One attempt at lookup(); null when another lookup read the peer's log further in the
     * meantime, so the stored counts no longer describe this answer's head.
     *
     * @return array{address: string, host: string, user: array<string, mixed>, devices: list<array<string, mixed>>, log: array{tree_size: int, root_hash: string}}|null
     */
    private function lookupOnce(string $username, string $host): ?array
    {
        $peer = $this->peer($host);
        $data = $this->requestUser($peer, $username);
        $head = $this->verifiedHead($peer, $data['head'], array_values($data['consistency']), $data['witnesses'] ?? []);
        $user = $data['user'];
        if (($user['username'] ?? null) !== $username || !is_string($user['box_public'] ?? null) || !is_string($user['sign_public'] ?? null)) {
            throw new FederationException("{$host} answered about a different user.");
        }
        // Read the rest of the peer's log up to this head, so that this server knows how
        // many entries name the user and can refuse an answer that leaves one out.
        $this->readLog($peer, $head);
        $expected = $this->peers->entriesAbout($host, $username);
        if ($expected['scanned'] !== $head['tree_size']) {
            return null; // another lookup stored a different stretch of the log meanwhile
        }

        $history = self::replayUserLog($host, $username, $data['entries'], $head);
        if (count($data['entries']) !== $expected['entries'] || $history['last_index'] !== $expected['last_index']) {
            throw new FederationException("{$host} did not serve every log entry about {$username}: its log has {$expected['entries']}, the answer " . count($data['entries']) . '.');
        }
        $identity = $history['identity'];
        if ($identity === null) {
            throw new FederationException("{$host} has no identity entry for {$username} in its log.");
        }
        if ($identity['box_public'] !== $user['box_public'] || $identity['sign_public'] !== $user['sign_public']) {
            throw new FederationException("{$host} claims keys for {$username} that its log does not vouch for.");
        }
        $devices = self::vouchedDevices($host, $username, $data['devices'], $history['devices']);

        return [
            'address' => "{$username}@{$host}",
            'host' => $host,
            'user' => ['username' => $username, 'display_name' => is_string($user['display_name'] ?? null) ? $user['display_name'] : $username, 'box_public' => $user['box_public'], 'sign_public' => $user['sign_public']],
            'devices' => $devices,
            'log' => ['tree_size' => $head['tree_size'], 'root_hash' => $head['root_hash']],
        ];
    }

    /**
     * Ask the peer about one of its users. Only the shape of the answer is checked here.
     *
     * @param array{host: string, log_public_key: non-empty-string, tree_size: int, root_hash: ?string, witnesses: list<string>} $peer
     * @return array{user: array<mixed>, devices: array<mixed>, head: array<mixed>, entries: array<mixed>, consistency: array<mixed>, witnesses?: array<mixed>}
     */
    private function requestUser(array $peer, string $username): array
    {
        $host = $peer['host'];
        $path = '/api/federation/users/' . rawurlencode($username) . '?since=' . $peer['tree_size'];
        $res = $this->transport->request('GET', $this->origin($host) . $path, $this->sign($host, 'GET', $path));
        if ($res['status'] === 404) {
            throw new FederationException("No one called {$username} on {$host}.");
        }
        if ($res['status'] !== 200) {
            throw new FederationException("{$host} refused the lookup (HTTP {$res['status']}).");
        }
        $data = json_decode($res['body'], true);
        if (!is_array($data) || !is_array($data['user'] ?? null) || !is_array($data['devices'] ?? null) || !is_array($data['head'] ?? null) || !is_array($data['entries'] ?? null) || !is_array($data['consistency'] ?? null) || !is_array($data['witnesses'] ?? [])) {
            throw new FederationException("{$host} answered the lookup with a malformed body.");
        }

        return $data;
    }

    /**
     * Replay the user's log entries in log order, each proven to be in the tree the head
     * commits to, and return the identity and device keys they leave bound.
     *
     * @param array<mixed> $entries
     * @param array{tree_size: int, root_hash: string} $head
     * @return array{identity: ?array{box_public: string, sign_public: string}, devices: array<string, string>, last_index: int}
     */
    private static function replayUserLog(string $host, string $username, array $entries, array $head): array
    {
        $identity = null;
        $devices = [];
        $previous = -1;
        foreach ($entries as $entry) {
            [$previous, $payload] = self::provenEntry($host, $username, $entry, $previous, $head);
            $type = $payload['type'] ?? null;
            if ($type === 'identity') {
                if (!is_string($payload['box_public'] ?? null) || !is_string($payload['sign_public'] ?? null)) {
                    throw new FederationException("{$host} served a malformed identity entry.");
                }
                $identity = ['box_public' => $payload['box_public'], 'sign_public' => $payload['sign_public']];
            } elseif ($type === 'device' || $type === 'device-revoked') {
                self::applyDeviceEntry($host, $type, $payload, $devices);
            } else {
                throw new FederationException("{$host} served a log entry of an unknown type.");
            }
        }

        return ['identity' => $identity, 'devices' => $devices, 'last_index' => $previous];
    }

    /**
     * Check one served log entry: well formed, after the previous one, included in the
     * tree under $head, and about $username. Returns its index and decoded payload.
     *
     * @param array{tree_size: int, root_hash: string} $head
     * @return array{int, array<mixed>}
     */
    private static function provenEntry(string $host, string $username, mixed $entry, int $previous, array $head): array
    {
        if (!is_array($entry) || !is_int($entry['index'] ?? null) || !is_string($entry['payload'] ?? null) || !is_array($entry['proof'] ?? null)) {
            throw new FederationException("{$host} served a malformed log entry.");
        }
        if ($entry['index'] <= $previous || $entry['index'] >= $head['tree_size']) {
            throw new FederationException("{$host} served log entries out of order.");
        }
        if (!MerkleTree::verifyInclusion(MerkleTree::leafHash($entry['payload']), $entry['index'], $head['tree_size'], self::hexProof($entry['proof']), (string) hex2bin($head['root_hash']))) {
            throw new FederationException("{$host} served a log entry that is not in its tree.");
        }
        $payload = json_decode($entry['payload'], true);
        if (!is_array($payload) || ($payload['username'] ?? null) !== $username) {
            throw new FederationException("{$host} served a log entry for someone else.");
        }

        return [$entry['index'], $payload];
    }

    /**
     * Bind (`device`) or unbind (`device-revoked`) a device key.
     *
     * @param array<mixed> $payload
     * @param array<string, string> $devices
     */
    private static function applyDeviceEntry(string $host, string $type, array $payload, array &$devices): void
    {
        if (!is_string($payload['device_id'] ?? null) || ($type === 'device' && !is_string($payload['mls_signature_public'] ?? null))) {
            throw new FederationException("{$host} served a malformed device entry.");
        }
        if ($type === 'device') {
            $devices[$payload['device_id']] = $payload['mls_signature_public'];
        } else {
            unset($devices[$payload['device_id']]);
        }
    }

    /**
     * The devices the peer lists, each required to carry the key its log binds.
     *
     * @param array<mixed> $listed
     * @param array<string, string> $bound
     * @return list<array{device_id: string, mls_signature_public: string, label: string}>
     */
    private static function vouchedDevices(string $host, string $username, array $listed, array $bound): array
    {
        $devices = [];
        foreach ($listed as $device) {
            if (!is_array($device) || !is_string($device['device_id'] ?? null) || !is_string($device['mls_signature_public'] ?? null)) {
                throw new FederationException("{$host} served a malformed device.");
            }
            if (($bound[$device['device_id']] ?? null) !== $device['mls_signature_public']) {
                throw new FederationException("{$host} lists a device for {$username} that its log does not vouch for.");
            }
            $devices[] = ['device_id' => $device['device_id'], 'mls_signature_public' => $device['mls_signature_public'], 'label' => is_string($device['label'] ?? null) ? $device['label'] : ''];
        }

        return $devices;
    }

    /**
     * Hex-encoded proof hashes as raw bytes; anything that is not a string becomes ''.
     *
     * @param array<mixed> $proof
     * @return list<string>
     */
    private static function hexProof(array $proof): array
    {
        return array_values(array_map(static fn ($p) => is_string($p) ? (string) hex2bin($p) : '', $proof));
    }

    /**
     * Check a head against the pinned key, the last head seen and the peer's witnesses,
     * then remember it.
     *
     * @param array{host: string, log_public_key: non-empty-string, tree_size: int, root_hash: ?string, witnesses: list<string>} $peer
     * @param array<string, mixed> $head
     * @param list<mixed> $consistency
     * @param array<mixed> $witnesses cosignatures the peer served with the head
     * @return array{tree_size: int, root_hash: string}
     */
    private function verifiedHead(array $peer, array $head, array $consistency, array $witnesses): array
    {
        ['size' => $size, 'root' => $root, 'timestamp' => $timestamp, 'signature' => $signature] = self::parseHead($peer['host'], $head);
        if (!sodium_crypto_sign_verify_detached($signature, TransparencyLog::headMessage($size, $root, $timestamp), $peer['log_public_key'])) {
            throw new FederationException("The tree head of {$peer['host']} is not signed by its pinned log key.");
        }
        if ($size < $peer['tree_size']) {
            throw new FederationException("The log of {$peer['host']} shrank from {$peer['tree_size']} to {$size} entries.");
        }
        if ($peer['tree_size'] > 0 && $peer['root_hash'] !== null
            && !MerkleTree::verifyConsistency($peer['tree_size'], $size, (string) hex2bin($peer['root_hash']), (string) hex2bin($root), self::hexProof($consistency))) {
            throw new FederationException("The log of {$peer['host']} no longer extends the history it showed before.");
        }
        $this->checkWitnesses($peer, $size, $root, $witnesses);
        $this->peers->advance($peer['host'], $size, $root);

        return ['tree_size' => $size, 'root_hash' => $root];
    }

    /**
     * Require a majority of the peer's pinned witnesses, and separately a majority of the
     * witnesses this operator trusts for that peer (FEDERATION_PEER_WITNESSES), to have
     * cosigned a head that the served one extends: the rule browsers apply to their own
     * server's log (transparency.js). The peer names its own witnesses, so the pinned set
     * only holds it to the witnesses it listed at first contact; the operator's set is the
     * one a peer cannot choose. The two are counted apart so that witnesses a peer adds
     * cannot outvote the operator's. A cosignature for a smaller tree counts only with a
     * consistency proof from it to the served head, so the peer cannot fork history after
     * the size a witness saw. A cosignature that fails is a refusal, not a vote short.
     *
     * @param array{host: string, log_public_key: non-empty-string, tree_size: int, root_hash: ?string, witnesses: list<string>} $peer
     * @param array<mixed> $witnesses
     */
    private function checkWitnesses(array $peer, int $size, string $root, array $witnesses): void
    {
        $host = $peer['host'];
        $pinned = $peer['witnesses'];
        $trusted = $this->trustedWitnesses[$host] ?? [];
        if ($pinned === [] && $trusted === []) {
            return;
        }
        $confirmed = [];
        foreach ($witnesses as $w) {
            $key = is_array($w) && is_string($w['public_key'] ?? null) ? base64_decode($w['public_key'], true) : false;
            if ($key === false || $key === '' || isset($confirmed[$key]) || (!in_array($key, $pinned, true) && !in_array($key, $trusted, true))) {
                continue; // a witness this server does not hold the peer to
            }
            $seen = $w['tree_size'] ?? null;
            $seenRoot = $w['root_hash'] ?? null;
            $signature = is_string($w['signature'] ?? null) ? base64_decode($w['signature'], true) : false;
            if (!is_int($seen) || $seen < 1 || $seen > $size || !is_string($seenRoot) || preg_match('/^[0-9a-f]{64}$/', $seenRoot) !== 1
                || $signature === false || strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES || !is_array($w['consistency'] ?? null)) {
                throw new FederationException("{$host} served a malformed witness cosignature.");
            }
            if (!sodium_crypto_sign_verify_detached($signature, Witness::message($seen, $seenRoot), $key)) {
                throw new FederationException("A witness cosignature on the log of {$host} does not verify.");
            }
            $extends = $seen === $size
                ? hash_equals($seenRoot, $root)
                : MerkleTree::verifyConsistency($seen, $size, (string) hex2bin($seenRoot), (string) hex2bin($root), self::hexProof(array_values($w['consistency'])));
            if (!$extends) {
                throw new FederationException("The log of {$host} does not extend what one of its witnesses saw: possible split view.");
            }
            $confirmed[$key] = true;
        }
        foreach (['' => $pinned, ' that this server trusts' => $trusted] as $which => $set) {
            $have = count(array_filter($set, static fn (string $k) => isset($confirmed[$k])));
            $quorum = intdiv(count($set), 2) + 1;
            if ($set !== [] && $have < $quorum) {
                throw new FederationException("Only {$have} of " . count($set) . " witnesses of {$host}{$which} have confirmed its log (need {$quorum}).");
            }
        }
    }

    /**
     * Parse FEDERATION_PEER_WITNESSES: `host=key,key;host=key`, base64 Ed25519 keys of the
     * witnesses this operator trusts for each peer's log. A malformed entry is an error,
     * not a skipped line, since it would silently weaken the check.
     *
     * @return array<string, list<string>>
     */
    public static function parseTrustedWitnesses(string $config): array
    {
        $out = [];
        foreach (array_filter(array_map('trim', explode(';', $config))) as $entry) {
            [$host, $keys] = array_pad(explode('=', $entry, 2), 2, '');
            $host = self::validHost($host);
            foreach (array_filter(array_map('trim', explode(',', $keys))) as $encoded) {
                $key = base64_decode($encoded, true);
                if ($key === false || strlen($key) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
                    throw new \InvalidArgumentException("FEDERATION_PEER_WITNESSES: {$encoded} is not a base64 Ed25519 public key.");
                }
                $out[$host][] = $key;
            }
            if (($out[$host] ?? []) === []) {
                throw new \InvalidArgumentException("FEDERATION_PEER_WITNESSES: no witness keys for {$host}.");
            }
            $out[$host] = array_values(array_unique($out[$host]));
        }

        return $out;
    }

    /**
     * The fields of a served tree head, or a FederationException if any is missing or
     * malformed. The signature is not checked here.
     *
     * @param array<string, mixed> $head
     * @return array{size: int, root: string, timestamp: int, signature: non-empty-string}
     */
    private static function parseHead(string $host, array $head): array
    {
        $size = $head['tree_size'] ?? null;
        $root = $head['root_hash'] ?? null;
        $timestamp = $head['timestamp'] ?? null;
        $signature = is_string($head['signature'] ?? null) ? base64_decode($head['signature'], true) : false;
        if (!is_int($size) || !is_string($root) || !is_int($timestamp) || $signature === false || $signature === '' || !ctype_xdigit($root) || strlen($root) !== 64) {
            throw new FederationException("{$host} served a malformed tree head.");
        }

        return ['size' => $size, 'root' => $root, 'timestamp' => $timestamp, 'signature' => $signature];
    }

    /**
     * Read the peer's log leaves from where this server last stopped up to $head (at most
     * LOG_PAGES_PER_LOOKUP pages), rebuild the tree from them and require its root to be
     * the head's root, or, when the backlog is longer, a prefix of it by a consistency
     * proof. Only then are the leaves counted per username, which is what lets lookup()
     * see that an answer left an entry out. Throws while the backlog is not yet read.
     *
     * @param array{host: string, log_public_key: non-empty-string, tree_size: int, root_hash: ?string, witnesses: list<string>} $peer
     * @param array{tree_size: int, root_hash: string} $head
     */
    private function readLog(array $peer, array $head): void
    {
        $host = $peer['host'];
        $scan = $this->peers->scan($host);
        $from = $scan['size'];
        $size = $from;
        $frontier = $scan['frontier'];
        if ($size > $head['tree_size']) {
            throw new FederationException("The log of {$host} shrank from {$size} to {$head['tree_size']} entries.");
        }
        $target = min($head['tree_size'], $size + self::LOG_PAGE * max(1, $this->logPagesPerLookup));
        $users = [];
        $consistency = [];
        while ($size < $target) {
            $end = min($target, $size + self::LOG_PAGE);
            // Only the last page of a run that stops short of the head needs a proof.
            $page = $this->fetchLogPage($host, $size, $end, $end === $target && $end < $head['tree_size'] ? $head['tree_size'] : null);
            foreach ($page['payloads'] as $payload) {
                $frontier = MerkleTree::compactAppend($frontier, $size, MerkleTree::leafHash($payload));
                $name = self::leafUsername($payload);
                if ($name !== null) {
                    $users[$name] = ['entries' => ($users[$name]['entries'] ?? 0) + 1, 'last_index' => $size];
                }
                $size++;
            }
            $consistency = $page['consistency'];
        }
        $root = MerkleTree::compactRoot($frontier);
        $headRoot = (string) hex2bin($head['root_hash']);
        $matches = $size === $head['tree_size']
            ? hash_equals($headRoot, $root)
            : MerkleTree::verifyConsistency($size, $head['tree_size'], $root, $headRoot, self::hexProof($consistency));
        if (!$matches) {
            throw new FederationException("The log entries {$host} served do not match its signed tree head.");
        }
        if ($size > $from) {
            // A concurrent lookup may have stored the same leaves first; then its counts stand.
            $this->peers->recordScan($host, $from, $size, $frontier, $users);
        }
        if ($size < $head['tree_size']) {
            throw new FederationException("Still reading the log of {$host} ({$size} of {$head['tree_size']} entries); try again in a moment.");
        }
    }

    /**
     * Leaves $start to $end of the peer's log as payloads in index order. With $treeSize
     * the peer also sends a proof that the first $end leaves are a prefix of that tree.
     *
     * @return array{payloads: list<string>, consistency: list<mixed>}
     */
    private function fetchLogPage(string $host, int $start, int $end, ?int $treeSize): array
    {
        $path = "/api/federation/log?start={$start}&end={$end}" . ($treeSize !== null ? "&tree_size={$treeSize}" : '');
        $res = $this->transport->request('GET', $this->origin($host) . $path, $this->sign($host, 'GET', $path));
        if ($res['status'] !== 200) {
            throw new FederationException("{$host} refused to serve its log (HTTP {$res['status']}).");
        }
        $data = json_decode($res['body'], true);
        if (!is_array($data) || !is_array($data['entries'] ?? null) || !array_is_list($data['entries']) || count($data['entries']) !== $end - $start) {
            throw new FederationException("{$host} served a malformed page of its log.");
        }
        $payloads = [];
        foreach ($data['entries'] as $offset => $entry) {
            if (!is_array($entry) || ($entry['index'] ?? null) !== $start + $offset || !is_string($entry['payload'] ?? null)) {
                throw new FederationException("{$host} served its log out of order.");
            }
            $payloads[] = $entry['payload'];
        }

        return ['payloads' => $payloads, 'consistency' => is_array($data['consistency'] ?? null) ? array_values($data['consistency']) : []];
    }

    /** The username a log leaf names, if it names a plausible one. */
    private static function leafUsername(string $payload): ?string
    {
        $decoded = json_decode($payload, true);
        $name = is_array($decoded) ? ($decoded['username'] ?? null) : null;

        return is_string($name) && $name !== '' && strlen($name) <= 64 ? $name : null;
    }

    // Incoming.

    /**
     * Leaves [start, end) of this server's log for a peer that reads it to see every entry
     * about the users it looks up; with tree_size, also a consistency proof from `end` to
     * that size, for a reader that stops short of the head. The log is public anyway; the
     * limit keeps one peer from making this server hash the tree in a loop.
     *
     * @return array{entries: list<array{index: int, payload: string}>, consistency: list<string>|null}
     */
    public function describeLog(int $start, int $end, ?int $treeSize, string $peer): array
    {
        if (!$this->limiter->attempt("fed-log:{$peer}", self::LOG_PAGES_PER_PEER, 60)) {
            throw new HttpError(429, 'Too many log requests from this server; try again in a minute.');
        }
        $size = $this->log->size();
        if ($start < 0 || $end <= $start || $end - $start > self::LOG_PAGE || $end > $size) {
            throw new HttpError(422, sprintf('Give 0 <= start < end <= %d, at most %d leaves apart.', $size, self::LOG_PAGE));
        }
        if ($treeSize !== null && ($treeSize < $end || $treeSize > $size)) {
            throw new HttpError(422, 'tree_size must be between end and the current log size.');
        }

        return [
            'entries' => $this->log->leafRange($start, $end),
            'consistency' => $treeSize === null || $treeSize === $end ? null : $this->log->consistencyBetween($end, $treeSize),
        ];
    }

    /**
     * Verify that a request was signed by the server it names, for this server. Returns
     * the sender's host.
     */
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
                && !$this->limiter->attempt('fed-first:' . $request->rateKey(), self::FIRST_CONTACTS_PER_ADDRESS, self::FETCH_WINDOW)) {
                throw new HttpError(429, 'Too many first contacts from this address; try again in a few minutes.');
            }
            $peer = $this->peer($host);
        } catch (FederationException $e) {
            throw new HttpError(401, $e->getMessage());
        }
        $raw = base64_decode($signature, true);
        if ($raw === false || $raw === '' || !sodium_crypto_sign_verify_detached($raw, self::signedMessage($host, strtolower($this->host()), $request->method, $request->path . ($request->rawQuery() !== '' ? '?' . $request->rawQuery() : ''), $timestamp, $nonce, $request->body()), $peer['log_public_key'])) {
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
            'witnesses' => $this->log->witnessed(),
        ];
    }

    // Addresses.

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
