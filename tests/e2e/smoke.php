<?php

declare(strict_types=1);

/**
 * End-to-end smoke test against a running AMS, speaking the real protocol over HTTP:
 * it registers two accounts with client-side keys, opens an end-to-end encrypted
 * conversation, and checks that the server relays - and only relays - ciphertext.
 *
 *   php tests/e2e/smoke.php http://localhost:8080 [stream-url]
 */

use Deost\Ams\Crypto\Protocol;

require dirname(__DIR__, 2) . '/vendor/autoload.php';

$base = rtrim($argv[1] ?? 'http://localhost:8080', '/');
$streamUrl = $argv[2] ?? $base . '/api/stream';

final class Client
{
    private string $jar;
    public string $csrf = '';

    public function __construct(private readonly string $base)
    {
        $this->jar = tempnam(sys_get_temp_dir(), 'ams-smoke-') ?: throw new RuntimeException('tempnam failed');
    }

    /** @return array{0: int, 1: mixed, 2: string} status, decoded JSON, raw body */
    public function request(string $method, string $path, mixed $json = null, array $headers = [], ?string $url = null, int $timeout = 15): array
    {
        $ch = curl_init($url ?? $this->base . $path);
        $h = ['Accept: application/json', ...$headers];
        if ($this->csrf !== '') {
            $h[] = 'X-CSRF-Token: ' . $this->csrf;
        }
        if ($json !== null) {
            $h[] = 'Content-Type: application/json';
            curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($json));
        }
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $h,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_COOKIEJAR => $this->jar,
            CURLOPT_COOKIEFILE => $this->jar,
            CURLOPT_TIMEOUT => $timeout,
        ]);
        $body = (string) curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);

        return [$status, json_decode($body, true), $body];
    }

    /** Read an endless SSE stream until $needle appears (or the timeout passes). */
    public function stream(string $url, string $needle, array $headers = [], int $timeout = 8): string
    {
        $buffer = '';
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_HTTPHEADER => ['Accept: text/event-stream', ...$headers],
            CURLOPT_COOKIEFILE => $this->jar,
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_WRITEFUNCTION => static function ($ch, string $chunk) use (&$buffer, $needle): int {
                $buffer .= $chunk;

                return str_contains($buffer, $needle) ? 0 : strlen($chunk); // 0 aborts the transfer
            },
        ]);
        curl_exec($ch);
        curl_close($ch);

        return $buffer;
    }

    public function page(string $path): string
    {
        [, , $html] = $this->request('GET', $path);
        if (preg_match('/name="csrf-token" content="([^"]+)"/', $html, $m)) {
            $this->csrf = $m[1];
        }

        return $html;
    }
}

$passed = 0;
$check = static function (string $name, bool $ok, string $detail = '') use (&$passed): void {
    if (!$ok) {
        fwrite(STDERR, "  \033[31m✘ {$name}\033[0m {$detail}\n");
        exit(1);
    }
    $passed++;
    echo "  \033[32m✔\033[0m {$name}\n";
};

echo "AMS end-to-end smoke test → {$base}\n";

$anon = new Client($base);
[$status, $health] = $anon->request('GET', '/health');
$check('health check', $status === 200 && ($health['status'] ?? '') === 'ok', json_encode($health) ?: '');
$check('anonymous users are kept out', $anon->request('GET', '/api/conversations')[0] === 401);
// A request with a dead session cookie (a page that just signed out) is refused without
// being handed a new session, which would replace the cookie the sign-in page holds.
$ch = curl_init($base . '/api/conversations');
curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_HTTPHEADER => ['Accept: application/json', 'Cookie: ams_session=' . bin2hex(random_bytes(20))]]);
$raw = (string) curl_exec($ch);
$code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
curl_close($ch);
$check('a stale session cookie is refused without issuing a new one', $code === 401 && stripos($raw, "
set-cookie:") === false, substr($raw, 0, 300));
[, $ledger] = $anon->request('GET', '/api/ledger');
[, $head] = $anon->request('GET', '/api/transparency/head');
$check('public ledger and transparency head are served', isset($ledger['summary'], $head['head']['root_hash']));

/** Register exactly as a browser does: keys and KDF run client-side. */
$register = static function (string $prefix) use ($base, $check): array {
    $client = new Client($base);
    $client->page('/register');
    $username = $prefix . '_' . bin2hex(random_bytes(4));
    $password = 'smoke-' . bin2hex(random_bytes(6));
    $salt = random_bytes(Protocol::SALT_BYTES);
    $keys = Protocol::deriveKeys($password, $salt);
    $id = Protocol::newIdentity();
    [$status, $res] = $client->request('POST', '/register', [
        'username' => $username,
        'display_name' => ucfirst($prefix),
        'auth_key' => base64_encode($keys['auth']),
        'kdf_salt' => base64_encode($salt),
        'kdf_ops' => Protocol::KDF_OPS,
        'kdf_mem' => Protocol::KDF_MEM,
        'box_public' => base64_encode($id['box_public']),
        'sign_public' => base64_encode($id['sign_public']),
        'identity_ciphertext' => base64_encode(Protocol::sealIdentity($id['box_secret'], $id['sign_secret'], $keys['unlock'], Protocol::identityContext($username))),
    ]);
    $check("registered {$username}", $status === 201, (string) json_encode($res));
    $client->csrf = $res['csrf'];

    return ['client' => $client, 'user' => $res['user'], 'password' => $password] + $id;
};

$alice = $register('alice');
$bob = $register('bob');

$noCsrf = new Client($base);
[$status] = $noCsrf->request('POST', '/api/conversations', ['kind' => 'direct']);
$check('state-changing requests need a session and CSRF token', in_array($status, [401, 403], true));

// Zero-knowledge login round trip for Bob.
$bobAgain = new Client($base);
$bobAgain->page('/login');
[, $params] = $bobAgain->request('GET', '/api/auth/params?username=' . $bob['user']['username']);
$derived = Protocol::deriveKeys($bob['password'], base64_decode($params['salt']), $params['ops'], $params['mem']);
[$status, $login] = $bobAgain->request('POST', '/login', ['username' => $bob['user']['username'], 'auth_key' => base64_encode($derived['auth'])]);
$identity = Protocol::openIdentity(base64_decode($login['vault']['identity_ciphertext']), $derived['unlock'], Protocol::identityContext($bob['user']['username']));
$check('zero-knowledge login unlocks the identity', $status === 200 && $identity['box_secret'] === $bob['box_secret']);

// Alice opens an end-to-end encrypted conversation.
[, $draw] = $alice['client']->request('POST', '/api/entropy/draw', []);
$noise = null;
if (($draw['draw']['source'] ?? '') === 'random.org') {
    $random = json_decode($draw['draw']['random'], true);
    $noise = substr(base64_decode($random['data'][0]), $draw['draw']['index'] * 32, 32);
}
$key = Protocol::mixKey($noise);
$sealed = [];
foreach ([$alice, $bob] as $member) {
    $sealed[(string) $member['user']['id']] = base64_encode(Protocol::sealKey($key, $member['box_public']));
}
[$status, $created] = $alice['client']->request('POST', '/api/conversations', [
    'kind' => 'direct', 'usernames' => [$bob['user']['username']], 'draw_id' => $draw['draw']['draw_id'], 'sealed_keys' => $sealed,
]);
$cid = $created['conversation']['id'] ?? 0;
$check("conversation #{$cid} created (key source: {$draw['draw']['source']})", $status === 201 && $cid > 0, (string) json_encode($created));

$secret = 'smoke secret ' . bin2hex(random_bytes(4)) . ' ⛈️';
$msg = Protocol::encryptMessage(['v' => 2, 'id' => 'smoke', 'ts' => time(), 'text' => $secret], $key, $cid, 1, $alice['user']['id'], 1, $alice['sign_secret']);
[$status, $sent] = $alice['client']->request('POST', "/api/conversations/{$cid}/messages", [
    'epoch' => 1, 'counter' => 1, 'nonce' => base64_encode($msg['nonce']), 'ciphertext' => base64_encode($msg['ciphertext']), 'signature' => base64_encode($msg['signature']),
]);
$check('signed ciphertext accepted', $status === 201, (string) json_encode($sent));
$check('the server stores no plaintext', !str_contains(json_encode($sent) ?: '', 'smoke secret'));

// Bob's first message in this epoch, so counter 1; what should fail is the signature.
$forged = Protocol::encryptMessage(['text' => 'forged'], $key, $cid, 1, $alice['user']['id'], 1, $bob['sign_secret']);
[$status] = $bob['client']->request('POST', "/api/conversations/{$cid}/messages", [
    'epoch' => 1, 'counter' => 1, 'nonce' => base64_encode($forged['nonce']), 'ciphertext' => base64_encode($forged['ciphertext']), 'signature' => base64_encode($forged['signature']),
]);
$check('forged signatures are rejected', $status === 422);

// Bob decrypts with the key sealed to him.
[, $inbox] = $bob['client']->request('GET', '/api/conversations');
$conversation = array_values(array_filter($inbox['conversations'], static fn ($c) => $c['id'] === $cid))[0] ?? null;
$bobKey = Protocol::openKey(base64_decode($conversation['keys'][0]['sealed_key']), $bob['box_public'], $bob['box_secret']);
[, $history] = $bob['client']->request('GET', "/api/conversations/{$cid}/messages");
$env = end($history['messages']);
$plain = Protocol::decryptMessage(base64_decode($env['nonce']), base64_decode($env['ciphertext']), $bobKey, $cid, 1, $alice['user']['id'], 1);
$check('recipient decrypts with the key sealed to them', $plain['text'] === $secret && $conversation['unread'] === 1);

// Realtime: the stream replays the event (as ciphertext) after a reconnect.
$stream = $bob['client']->stream($streamUrl, $env['ciphertext'], ['Last-Event-ID: 0-0']);
$check('realtime stream delivers the encrypted event', str_contains($stream, 'event: message.created') && str_contains($stream, $env['ciphertext']), substr($stream, 0, 200));

echo "All {$passed} smoke checks passed.\n";
