<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Unit\Federation;

use Deost\Ams\Federation\CurlTransport;
use Deost\Ams\Federation\FederationException;
use Deost\Ams\Federation\PeerAddress;
use PHPUnit\Framework\TestCase;

/**
 * A peer's answer is read into memory, so its size is capped (internal review 2,
 * finding 9): whether the peer announces the size or streams without announcing it.
 */
final class CurlTransportTest extends TestCase
{
    /** @var resource|null */
    private $server = null;
    private string $dir = '';
    private int $port = 0;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/ams-big-peer-' . bin2hex(random_bytes(4));
        mkdir($this->dir);
        file_put_contents($this->dir . '/index.php', <<<'PHP'
            <?php
            $size = (int) ($_GET['size'] ?? 0);
            header('Content-Type: application/json');
            if (($_GET['announce'] ?? '') === '1') {
                header('Content-Length: ' . $size);
            }
            $chunk = str_repeat('a', 65536);
            for ($sent = 0; $sent < $size; $sent += strlen($chunk)) {
                echo substr($chunk, 0, min(strlen($chunk), $size - $sent));
                flush();
            }
            PHP);
        $socket = stream_socket_server('tcp://127.0.0.1:0');
        self::assertNotFalse($socket);
        $this->port = (int) substr((string) stream_socket_get_name($socket, false), strlen('127.0.0.1:'));
        fclose($socket);
        $server = proc_open([PHP_BINARY, '-n', '-S', "127.0.0.1:{$this->port}", '-t', $this->dir, $this->dir . '/index.php'], [1 => ['file', $this->dir . '/out.log', 'w'], 2 => ['file', $this->dir . '/err.log', 'w']], $pipes);
        self::assertIsResource($server);
        $this->server = $server;
        $transport = new CurlTransport(5.0, new PeerAddress(true));
        for ($i = 0; $i < 50; $i++) {
            try {
                $transport->request('GET', "http://localhost:{$this->port}/?size=1");

                return;
            } catch (FederationException) {
                usleep(100_000);
            }
        }
        self::fail('the local server never answered');
    }

    protected function tearDown(): void
    {
        if ($this->server !== null) {
            proc_terminate($this->server);
            proc_close($this->server);
        }
        array_map('unlink', (array) glob($this->dir . '/*'));
        @rmdir($this->dir);
    }

    public function testAnAnswerWithinTheCapIsRead(): void
    {
        $res = (new CurlTransport(5.0, new PeerAddress(true), 100_000))->request('GET', "http://localhost:{$this->port}/?size=100000&announce=1");
        self::assertSame(200, $res['status']);
        self::assertSame(100_000, strlen($res['body']));
    }

    public function testAnAnnouncedOversizedAnswerIsRefused(): void
    {
        $this->expectException(FederationException::class);
        (new CurlTransport(5.0, new PeerAddress(true), 100_000))->request('GET', "http://localhost:{$this->port}/?size=100001&announce=1");
    }

    public function testAnUnannouncedOversizedAnswerIsCutOff(): void
    {
        try {
            (new CurlTransport(5.0, new PeerAddress(true), 100_000))->request('GET', "http://localhost:{$this->port}/?size=3000000");
            self::fail('A 3 MB answer was read whole.');
        } catch (FederationException $e) {
            self::assertStringContainsString('larger than', $e->getMessage());
        }
    }
}
