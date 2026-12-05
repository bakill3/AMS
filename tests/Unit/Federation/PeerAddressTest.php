<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Unit\Federation;

use Deost\Ams\Federation\CurlTransport;
use Deost\Ams\Federation\FederationException;
use Deost\Ams\Federation\PeerAddress;
use PHPUnit\Framework\TestCase;

/**
 * A federation request names its own server, and this server connects there before it
 * can check a signature. Where it may connect is decided here, on resolved addresses.
 */
final class PeerAddressTest extends TestCase
{
    /** @param array<string, list<string>> $dns */
    private static function policy(array $dns, bool $allowPrivate = false): PeerAddress
    {
        return new PeerAddress($allowPrivate, static fn (string $host): array => $dns[$host] ?? []);
    }

    private static function refused(PeerAddress $policy, string $host): string
    {
        try {
            $policy->pin($host);
        } catch (FederationException $e) {
            return $e->getMessage();
        }
        self::fail("{$host} was not refused.");
    }

    public function testPinsAPublicAddress(): void
    {
        $policy = self::policy(['peer.example' => ['93.184.216.34'], 'v6.example' => ['2606:4700::1111']]);

        self::assertSame('93.184.216.34', $policy->pin('peer.example'));
        self::assertSame('93.184.216.34', $policy->pin('peer.example:8443'), 'the port is not part of the name');
        self::assertSame('2606:4700::1111', $policy->pin('v6.example'));
        self::assertSame('93.184.216.34', $policy->pin('93.184.216.34'), 'a literal address is not looked up');
    }

    public function testRefusesInternalAddressesByDefault(): void
    {
        $policy = self::policy([
            'loop.example' => ['127.0.0.1'],
            'lan.example' => ['192.168.0.10'],
            'meta.example' => ['169.254.169.254'],
            'ula.example' => ['fd00::1'],
            'mapped.example' => ['::ffff:127.0.0.1'],
            'zero.example' => ['0.0.0.0'],
            'multi.example' => ['239.1.1.1'],
            'v6loop.example' => ['::1'],
            'mixed.example' => ['93.184.216.34', '10.0.0.1'],
        ]);
        foreach (['loop.example', 'lan.example', 'meta.example', 'ula.example', 'mapped.example', 'zero.example', 'multi.example', 'v6loop.example', '127.0.0.1', '10.0.0.1:443'] as $host) {
            self::assertStringContainsString('refuses', self::refused($policy, $host), $host);
        }
        // One bad record is enough: the attacker controls which one a resolver returns.
        self::assertStringContainsString('refuses', self::refused($policy, 'mixed.example'));
        self::assertStringContainsString('does not resolve', self::refused($policy, 'nowhere.example'));
    }

    public function testTheDevelopmentFlagAllowsLoopbackAndPrivateButNotTheRest(): void
    {
        $policy = self::policy([
            'localhost' => ['127.0.0.1'],
            'proxy' => ['172.18.0.5'],
            'ula.example' => ['fd00::1'],
            'meta.example' => ['169.254.169.254'],
            'zero.example' => ['0.0.0.0'],
            'multi.example' => ['ff02::1'],
        ], true);

        self::assertSame('127.0.0.1', $policy->pin('localhost:8093'));
        self::assertSame(['127.0.0.1', '::1'], $policy->pinAll('localhost'), 'localhost is loopback whatever DNS says');
        self::assertSame(['127.0.0.1', '::1'], self::policy(['localhost' => ['93.184.216.34']], true)->pinAll('app.localhost'));
        self::assertSame('172.18.0.5', $policy->pin('proxy'));
        self::assertSame('fd00::1', $policy->pin('ula.example'));
        foreach (['meta.example', 'zero.example', 'multi.example'] as $host) {
            self::assertStringContainsString('refuses', self::refused($policy, $host), $host);
        }
    }

    public function testTheTransportRefusesBeforeConnecting(): void
    {
        $transport = new CurlTransport(2.0, new PeerAddress(false));
        foreach (['https://127.0.0.1:9/.well-known/ams', 'https://localhost:9/.well-known/ams', 'http://10.0.0.1:9/', 'https://[::1]:9/'] as $url) {
            try {
                $transport->request('GET', $url);
                self::fail("{$url} was fetched.");
            } catch (FederationException $e) {
                self::assertStringContainsString('refuses', $e->getMessage(), $url);
            }
        }
    }

    public function testTheTransportOnlySpeaksHttp(): void
    {
        $transport = new CurlTransport(2.0, new PeerAddress(true));
        foreach (['file:///etc/passwd', 'gopher://127.0.0.1:9/', 'ftp://127.0.0.1/'] as $url) {
            try {
                $transport->request('GET', $url);
                self::fail("{$url} was fetched.");
            } catch (FederationException $e) {
                self::assertStringContainsString('http', $e->getMessage(), $url);
            }
        }
    }

    public function testTheTransportConnectsToThePinnedAddress(): void
    {
        // pinned.invalid has no DNS at all; reaching port 9 on loopback (refused, nothing
        // listens there) proves curl used the address the policy checked.
        $transport = new CurlTransport(2.0, self::policy(['pinned.invalid' => ['127.0.0.1']], true));
        try {
            $transport->request('GET', 'http://pinned.invalid:9/.well-known/ams');
            self::fail('Something answered on port 9.');
        } catch (FederationException $e) {
            self::assertStringContainsString('Could not reach', $e->getMessage());
            self::assertStringNotContainsStringIgnoringCase('resolve', $e->getMessage());
        }
    }

    public function testTheDevelopmentSetupStillReachesALocalServer(): void
    {
        // The two-server federation tests run peers on localhost with plain HTTP and the
        // development flag; a real request must still get through.
        $dir = sys_get_temp_dir() . '/ams-peer-' . bin2hex(random_bytes(4));
        mkdir($dir);
        file_put_contents($dir . '/index.php', '<?php header("Content-Type: application/json"); echo json_encode(["path" => $_SERVER["REQUEST_URI"], "host" => $_SERVER["HTTP_HOST"]]);');
        $socket = stream_socket_server('tcp://127.0.0.1:0');
        self::assertNotFalse($socket);
        $port = (int) substr((string) stream_socket_get_name($socket, false), strlen('127.0.0.1:'));
        fclose($socket);
        $server = proc_open([PHP_BINARY, '-n', '-S', "127.0.0.1:{$port}", '-t', $dir, $dir . '/index.php'], [1 => ['file', $dir . '/out.log', 'w'], 2 => ['file', $dir . '/err.log', 'w']], $pipes);
        self::assertIsResource($server);
        try {
            $transport = new CurlTransport(5.0, new PeerAddress(true));
            $res = null;
            for ($i = 0; $i < 50 && $res === null; $i++) {
                try {
                    $res = $transport->request('GET', "http://localhost:{$port}/.well-known/ams");
                } catch (FederationException) {
                    usleep(100_000);
                }
            }
            self::assertNotNull($res, 'the local server never answered');
            self::assertSame(200, $res['status']);
            self::assertSame(['path' => '/.well-known/ams', 'host' => "localhost:{$port}"], json_decode($res['body'], true));

            $this->expectException(FederationException::class);
            (new CurlTransport(5.0, new PeerAddress(false)))->request('GET', "http://localhost:{$port}/.well-known/ams");
        } finally {
            proc_terminate($server);
            proc_close($server);
            array_map('unlink', (array) glob($dir . '/*'));
            @rmdir($dir);
        }
    }
}
