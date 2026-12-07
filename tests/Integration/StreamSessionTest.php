<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

/**
 * The PHP event stream (the fallback without the async server) holds a connection for
 * STREAM_SECONDS. A session ended meanwhile (revocation, recovery, sign-out) must stop
 * receiving events within a heartbeat, as it does on the async server, not at the end
 * of the connection.
 */
final class StreamSessionTest extends IntegrationTestCase
{
    public function testTheStreamStopsSoonAfterItsSessionEnds(): void
    {
        $app = $this->appWithDatabase();
        if (!function_exists('proc_open')) {
            self::markTestSkipped('proc_open is disabled.');
        }
        $user = $this->makeUser('alice');
        $token = $app->sessions()->start($user['id']);

        // The stream runs in its own process, because it ends output buffering and sleeps.
        $child = <<<'PHP'
            <?php
            require $argv[1] . '/vendor/autoload.php';
            $_ENV['APP_KEY'] ??= 'base64:' . base64_encode(str_repeat("\x42", 32));
            $app = Deost\Ams\App::boot($argv[1]);
            $_SESSION = ['uid' => (int) $argv[2], 'sid' => $argv[3]];
            $started = microtime(true);
            (new Deost\Ams\Controllers\StreamController($app))->stream(new Deost\Ams\Http\Request('GET', '/api/stream', [], [], []))->send();
            fwrite(STDERR, sprintf("%.2f", microtime(true) - $started));
            PHP;
        $script = tempnam(sys_get_temp_dir(), 'ams-stream-') . '.php';
        file_put_contents($script, $child);
        $env = getenv() + $_ENV;
        $env['STREAM_SECONDS'] = '20';
        $env = array_filter($env, 'is_string');

        $process = proc_open(
            [PHP_BINARY, ...(php_ini_loaded_file() !== false ? ['-c', php_ini_loaded_file()] : []), $script, $app->root, (string) $user['id'], $token],
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
            null,
            $env,
        );
        self::assertIsResource($process);
        try {
            $first = (string) fgets($pipes[1]);
            self::assertStringStartsWith('retry:', $first, 'the stream opened');
            stream_set_blocking($pipes[1], false);
            usleep(1_500_000);
            self::assertTrue(proc_get_status($process)['running'], 'a live session keeps its stream');
            $app->sessions()->end($token);
            $deadline = microtime(true) + 15;
            while (proc_get_status($process)['running'] && microtime(true) < $deadline) {
                fread($pipes[1], 65536);
                usleep(100_000);
            }
            $elapsed = (float) stream_get_contents($pipes[2]);
            self::assertFalse(proc_get_status($process)['running'], 'the stream closed');
            self::assertLessThan(12, $elapsed, 'within a few seconds of the sign-out, not at the 20 s deadline');
        } finally {
            proc_terminate($process);
            proc_close($process);
            @unlink($script);
        }
    }
}
