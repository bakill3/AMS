<?php

declare(strict_types=1);

/**
 * Server benchmark: message send latency and throughput, and realtime fan-out to many
 * open streams. Clients do the cryptography exactly as tests/e2e/smoke.php does, so the
 * server runs its real checks (session, CSRF, counter, signature) on every message.
 *
 *   php bench/server.php http://localhost:8080 [--senders=8] [--messages=400]
 *                        [--streams=500] [--stream-url=URL] [--docker] [--json=out.json]
 *
 * --docker samples `docker stats` for the compose services while the streams are open,
 * and counts the Redis AOF fsyncs that were slow enough to hold writes back.
 * Registration is limited to 20 accounts per hour per address, so senders is at most 19.
 */

use Deost\Ams\Crypto\Protocol;

require dirname(__DIR__) . '/vendor/autoload.php';

// getopt() stops at the first positional argument, so options are read by hand.
$opts = [];
$base = 'http://localhost:8080';
foreach (array_slice($argv, 1) as $arg) {
    if (preg_match('/^--([a-z-]+)(?:=(.*))?$/', $arg, $m)) {
        $opts[$m[1]] = $m[2] ?? true;
    } else {
        $base = rtrim($arg, '/');
    }
}
// The server allows 40 messages per user per 10 seconds; each sender stays under that,
// so throughput below is what that many users can do, not the server's ceiling.
const SEND_LIMIT = 38;
$senders = max(1, min(19, (int) ($opts['senders'] ?? 8)));
$messages = min($senders * SEND_LIMIT, max($senders, (int) ($opts['messages'] ?? $senders * SEND_LIMIT)));
$streams = max(1, (int) ($opts['streams'] ?? 500));
// Behind the bundled proxy the stream is at /api/stream; a dev setup may serve it elsewhere.
$streamUrl = is_string($opts['stream-url'] ?? null) ? $opts['stream-url'] : $base . '/api/stream';

/** @return array{0:int,1:mixed,2:string} */
function http(string $method, string $url, string $jar, string $csrf = '', ?array $json = null): array
{
    $ch = curl_init($url);
    curl_setopt_array($ch, opts($method, $jar, $csrf, $json));
    $body = (string) curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);

    return [$status, json_decode($body, true), $body];
}

/** @return array<int, mixed> */
function opts(string $method, string $jar, string $csrf, ?array $json): array
{
    $h = ['Accept: application/json'];
    if ($csrf !== '') {
        $h[] = 'X-CSRF-Token: ' . $csrf;
    }
    $o = [CURLOPT_CUSTOMREQUEST => $method, CURLOPT_RETURNTRANSFER => true, CURLOPT_COOKIEJAR => $jar, CURLOPT_COOKIEFILE => $jar, CURLOPT_TIMEOUT => 30];
    if ($json !== null) {
        $h[] = 'Content-Type: application/json';
        $o[CURLOPT_POSTFIELDS] = json_encode($json);
    }
    $o[CURLOPT_HTTPHEADER] = $h;

    return $o;
}

/** @param list<float> $xs */
function pct(array $xs, float $p): float
{
    sort($xs);

    return $xs === [] ? 0.0 : $xs[(int) min(count($xs) - 1, floor($p * count($xs)))];
}

/** @param list<float> $xs @return array<string, float> */
function summary(array $xs): array
{
    return ['p50_ms' => round(pct($xs, 0.50), 2), 'p95_ms' => round(pct($xs, 0.95), 2), 'p99_ms' => round(pct($xs, 0.99), 2), 'max_ms' => round($xs === [] ? 0 : max($xs), 2)];
}

function register(string $base, string $prefix): array
{
    $jar = (string) tempnam(sys_get_temp_dir(), 'ams-bench-');
    [, , $html] = http('GET', $base . '/register', $jar);
    preg_match('/name="csrf-token" content="([^"]+)"/', $html, $m);
    $username = $prefix . '_' . bin2hex(random_bytes(4));
    $salt = random_bytes(Protocol::SALT_BYTES);
    $keys = Protocol::deriveKeys('bench-' . bin2hex(random_bytes(6)), $salt);
    $id = Protocol::newIdentity();
    [$status, $res] = http('POST', $base . '/register', $jar, $m[1] ?? '', [
        'username' => $username, 'display_name' => $prefix,
        'auth_key' => base64_encode($keys['auth']), 'kdf_salt' => base64_encode($salt),
        'kdf_ops' => Protocol::KDF_OPS, 'kdf_mem' => Protocol::KDF_MEM,
        'box_public' => base64_encode($id['box_public']), 'sign_public' => base64_encode($id['sign_public']),
        'identity_ciphertext' => base64_encode(Protocol::sealIdentity($id['box_secret'], $id['sign_secret'], $keys['unlock'], Protocol::identityContext($username))),
    ]);
    if ($status !== 201) {
        fwrite(STDERR, "registration failed ({$status}): " . json_encode($res) . "\n");
        exit(1);
    }

    return ['jar' => $jar, 'csrf' => $res['csrf'], 'user' => $res['user']] + $id;
}

function conversation(string $base, array $from, array $to): array
{
    [, $draw] = http('POST', $base . '/api/entropy/draw', $from['jar'], $from['csrf'], []);
    $key = Protocol::mixKey(null);
    $sealed = [];
    foreach ([$from, $to] as $member) {
        $sealed[(string) $member['user']['id']] = base64_encode(Protocol::sealKey($key, $member['box_public']));
    }
    [$status, $created] = http('POST', $base . '/api/conversations', $from['jar'], $from['csrf'], [
        'kind' => 'direct', 'usernames' => [$to['user']['username']], 'draw_id' => $draw['draw']['draw_id'], 'sealed_keys' => $sealed,
    ]);
    if ($status !== 201) {
        fwrite(STDERR, "conversation failed ({$status})\n");
        exit(1);
    }

    return ['id' => $created['conversation']['id'], 'key' => $key, 'counter' => 0];
}

function envelope(array $sender, array &$conv, int $bytes = 200): array
{
    $conv['counter']++;
    $m = Protocol::encryptMessage(['v' => 2, 'id' => bin2hex(random_bytes(8)), 'ts' => time(), 'text' => str_repeat('x', $bytes)], $conv['key'], $conv['id'], 1, $sender['user']['id'], $conv['counter'], $sender['sign_secret']);

    return ['epoch' => 1, 'counter' => $conv['counter'], 'nonce' => base64_encode($m['nonce']), 'ciphertext' => base64_encode($m['ciphertext']), 'signature' => base64_encode($m['signature'])];
}

function dockerStats(): array
{
    $out = shell_exec('docker stats --no-stream --format "{{.Name}}\t{{.MemUsage}}\t{{.CPUPerc}}" 2>/dev/null') ?? '';
    $rows = [];
    foreach (array_filter(explode("\n", trim($out))) as $line) {
        [$name, $mem, $cpu] = array_pad(explode("\t", $line), 3, '');
        $rows[$name] = ['memory' => trim(explode('/', $mem)[0]), 'cpu' => $cpu];
    }

    return $rows;
}

/**
 * Time the host spent stalled on I/O so far (Linux pressure stall information), in ms:
 * `some` while at least one task waited on I/O, `full` while every runnable task did.
 * Null where the kernel does not expose it.
 *
 * @return array{some: float, full: float}|null
 */
function ioStall(): ?array
{
    $raw = @file_get_contents('/proc/pressure/io');
    if (!is_string($raw) || preg_match('/^some .*total=(\d+)$/m', $raw, $some) !== 1 || preg_match('/^full .*total=(\d+)$/m', $raw, $full) !== 1) {
        return null;
    }

    return ['some' => (int) $some[1] / 1000, 'full' => (int) $full[1] / 1000];
}

/** Redis's count of AOF fsyncs slow enough that it held writes back, or null. */
function redisDelayedFsyncs(): ?int
{
    $out = (string) shell_exec('docker compose exec -T redis redis-cli INFO persistence 2>/dev/null');

    return preg_match('/^aof_delayed_fsync:(\d+)/m', $out, $m) === 1 ? (int) $m[1] : null;
}

$result = ['base' => $base, 'when' => gmdate('c'), 'php' => PHP_VERSION, 'senders' => $senders, 'messages' => $messages, 'streams' => $streams];
fwrite(STDERR, "registering {$senders} senders and one receiver\n");
$bob = register($base, 'bench_rx');
$pool = [];
for ($i = 0; $i < $senders; $i++) {
    $s = register($base, 'bench_tx' . $i);
    $pool[] = ['sender' => $s, 'conv' => conversation($base, $s, $bob)];
}

// 1. One sender, one request at a time: the latency a user sees.
$solo = &$pool[0];
$lat = [];
for ($i = 0; $i < SEND_LIMIT; $i++) {
    $env = envelope($solo['sender'], $solo['conv']);
    $t = hrtime(true);
    [$status] = http('POST', "{$base}/api/conversations/{$solo['conv']['id']}/messages", $solo['sender']['jar'], $solo['sender']['csrf'], $env);
    $lat[] = (hrtime(true) - $t) / 1e6;
    if ($status !== 201) {
        fwrite(STDERR, "send failed: {$status}\n");
        exit(1);
    }
}
unset($solo);
$result['send_sequential'] = ['requests' => count($lat)] + summary($lat);

// 2. Every sender with one request in flight: latency under concurrent writes. The send
// limit window is waited out first so the sequential run does not count against it.
sleep(11);
$ioBefore = ioStall();
$aofBefore = isset($opts['docker']) ? redisDelayedFsyncs() : null;
$mh = curl_multi_init();
$perSender = intdiv($messages, $senders);
$left = array_fill(0, $senders, $perSender);
$started = [];
$lat = [];
$first = [];
$failed = 0;
$launch = static function (int $i) use (&$pool, $base, $mh, &$started): void {
    $p = &$pool[$i];
    $ch = curl_init("{$base}/api/conversations/{$p['conv']['id']}/messages");
    curl_setopt_array($ch, opts('POST', $p['sender']['jar'], $p['sender']['csrf'], envelope($p['sender'], $p['conv'])));
    curl_setopt($ch, CURLOPT_PRIVATE, (string) $i);
    $started[(int) $ch] = hrtime(true);
    curl_multi_add_handle($mh, $ch);
};
$t0 = hrtime(true);
for ($i = 0; $i < $senders; $i++) {
    $left[$i]--;
    $launch($i);
}
do {
    curl_multi_exec($mh, $running);
    while ($info = curl_multi_info_read($mh)) {
        $ch = $info['handle'];
        $lat[] = (hrtime(true) - $started[(int) $ch]) / 1e6;
        if (curl_getinfo($ch, CURLINFO_RESPONSE_CODE) !== 201) {
            $failed++;
        }
        $i = (int) curl_getinfo($ch, CURLINFO_PRIVATE);
        $first[$i] ??= end($lat);
        curl_multi_remove_handle($mh, $ch);
        curl_close($ch);
        if ($left[$i]-- > 0) {
            $launch($i);
            $running = 1;
        }
    }
    if ($running) {
        curl_multi_select($mh, 0.05);
    }
} while ($running);
$elapsed = (hrtime(true) - $t0) / 1e9;
$result['send_concurrent'] = ['requests' => count($lat), 'in_flight' => $senders, 'failed' => $failed, 'per_second' => round(count($lat) / $elapsed, 1)] + summary($lat);
// The shape of the tail tells its causes apart. Requests that waited for a web worker to
// exist (Apache prefork starts 5 and spawns 1, 2, 4, 8 more per second) cluster near
// whole seconds and are mostly each sender's first request, sent while the proxy opened
// its upstream connections; lock or disk stalls fall anywhere and hit any request. A disk
// stall also shows in the host's I/O pressure and, for Redis, in its delayed fsyncs.
sort($lat);
$result['send_concurrent'] += [
    'over_1s' => count(array_filter($lat, static fn (float $ms): bool => $ms > 1000)),
    'slowest_ms' => implode(' ', array_map(static fn (float $ms): string => (string) round($ms), array_slice(array_reverse($lat), 0, 12))),
    'first_per_sender_max_ms' => round($first === [] ? 0 : max($first), 1),
];
$ioAfter = ioStall();
if ($ioBefore !== null && $ioAfter !== null) {
    $result['send_concurrent'] += ['io_stall_some_ms' => round($ioAfter['some'] - $ioBefore['some'], 1), 'io_stall_full_ms' => round($ioAfter['full'] - $ioBefore['full'], 1)];
}
$aofAfter = $aofBefore === null ? null : redisDelayedFsyncs();
if ($aofBefore !== null && $aofAfter !== null) {
    $result['send_concurrent']['redis_delayed_fsyncs'] = $aofAfter - $aofBefore;
}

// 3. The receiver holds many open streams; one message must reach every one of them.
fwrite(STDERR, "opening {$streams} streams\n");
$sm = curl_multi_init();
$buffers = [];
$connectedAt = [];
$handles = [];
for ($i = 0; $i < $streams; $i++) {
    $ch = curl_init($streamUrl);
    $buffers[$i] = '';
    curl_setopt_array($ch, [
        CURLOPT_HTTPHEADER => ['Accept: text/event-stream'], CURLOPT_COOKIEFILE => $bob['jar'], CURLOPT_TIMEOUT => 120,
        CURLOPT_WRITEFUNCTION => static function ($ch, string $chunk) use (&$buffers, $i): int { $buffers[$i] .= $chunk; return strlen($chunk); },
    ]);
    curl_multi_add_handle($sm, $ch);
    $handles[$i] = $ch;
}
$deadline = microtime(true) + 60;
do {
    curl_multi_exec($sm, $running);
    curl_multi_select($sm, 0.05);
    $open = count(array_filter($buffers, static fn ($b) => str_contains($b, ': connected')));
} while ($open < $streams && $running && microtime(true) < $deadline);
$result['streams_connected'] = $open;
if (isset($opts['docker'])) {
    $result['docker_with_streams_open'] = dockerStats();
}

// The senders used their allowance above; wait for the limit window to pass.
sleep(11);
$fan = [];
foreach ([0, 1, 2] as $round) {
    $p = &$pool[1 % $senders];
    $env = envelope($p['sender'], $p['conv']);
    $needle = $env['nonce'];
    $seen = [];
    $t = hrtime(true);
    $post = curl_init("{$base}/api/conversations/{$p['conv']['id']}/messages");
    curl_setopt_array($post, opts('POST', $p['sender']['jar'], $p['sender']['csrf'], $env));
    curl_multi_add_handle($sm, $post);
    unset($p);
    $deadline = microtime(true) + 30;
    do {
        curl_multi_exec($sm, $running);
        foreach ($buffers as $i => $b) {
            if (!isset($seen[$i]) && str_contains($b, $needle)) {
                $seen[$i] = (hrtime(true) - $t) / 1e6;
            }
        }
        curl_multi_select($sm, 0.01);
    } while (count($seen) < $open && microtime(true) < $deadline);
    $postStatus = (int) curl_getinfo($post, CURLINFO_RESPONSE_CODE);
    curl_multi_remove_handle($sm, $post);
    curl_close($post);
    $fan[] = ['post_status' => $postStatus, 'delivered' => count($seen), 'first_ms' => round($seen === [] ? 0 : min($seen), 1), 'all_ms' => round($seen === [] ? 0 : max($seen), 1)] + summary(array_values($seen));
}
$result['fanout'] = $fan;
$result['note'] = 'Each sender stays under the 40 messages per 10 s limit, so per_second is bounded by senders x limit.';
foreach ($handles as $ch) {
    curl_multi_remove_handle($sm, $ch);
    curl_close($ch);
}

$json = json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
echo $json, "\n";
if (is_string($opts['json'] ?? null)) {
    file_put_contents($opts['json'], $json . "\n");
}
