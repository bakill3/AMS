<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Unit\Http;

use Deost\Ams\Http\Request;
use PHPUnit\Framework\TestCase;

/**
 * Which address a request is charged to. X-Forwarded-For is a list anyone can start;
 * only the entries appended by proxies this server trusts mean anything.
 */
final class ClientAddressTest extends TestCase
{
    protected function tearDown(): void
    {
        foreach (['TRUSTED_PROXIES', 'TRUST_PROXY'] as $name) {
            unset($_ENV[$name], $_SERVER[$name]);
            putenv($name);
        }
    }

    private static function trust(string $proxies): void
    {
        $_ENV['TRUSTED_PROXIES'] = $proxies;
    }

    /** @param array<string, string> $server */
    private static function request(array $server): Request
    {
        return new Request('GET', '/', [], [], $server);
    }

    public function testForwardedHeadersAreIgnoredByDefault(): void
    {
        $request = self::request(['REMOTE_ADDR' => '203.0.113.7', 'HTTP_X_FORWARDED_FOR' => '198.51.100.1', 'HTTP_X_FORWARDED_PROTO' => 'https']);

        self::assertSame('203.0.113.7', $request->ip());
        self::assertFalse($request->isSecure());
    }

    public function testTheOldAllOrNothingSwitchNoLongerTrustsEveryone(): void
    {
        $_ENV['TRUST_PROXY'] = 'true';
        $request = self::request(['REMOTE_ADDR' => '203.0.113.7', 'HTTP_X_FORWARDED_FOR' => '198.51.100.1']);

        self::assertSame('203.0.113.7', $request->ip());
    }

    public function testTakesTheRightmostEntryNoTrustedProxyAdded(): void
    {
        self::trust('10.0.0.0/8, 192.168.1.10');
        // The client wrote the first entry itself; the trusted proxy appended the second.
        $spoofed = self::request(['REMOTE_ADDR' => '10.1.2.3', 'HTTP_X_FORWARDED_FOR' => '198.51.100.1, 203.0.113.9']);
        self::assertSame('203.0.113.9', $spoofed->ip());

        // Two trusted hops in front of the client.
        $chain = self::request(['REMOTE_ADDR' => '10.1.2.3', 'HTTP_X_FORWARDED_FOR' => '198.51.100.1, 203.0.113.9, 192.168.1.10']);
        self::assertSame('203.0.113.9', $chain->ip());
    }

    public function testAnUntrustedPeerCannotForwardAnything(): void
    {
        self::trust('10.0.0.0/8');
        $request = self::request(['REMOTE_ADDR' => '203.0.113.7', 'HTTP_X_FORWARDED_FOR' => '198.51.100.1', 'HTTP_X_FORWARDED_PROTO' => 'https']);

        self::assertSame('203.0.113.7', $request->ip());
        self::assertFalse($request->isSecure());
    }

    public function testATrustedProxyCanSayTheRequestWasHttps(): void
    {
        self::trust('10.0.0.0/8');
        $request = self::request(['REMOTE_ADDR' => '10.0.0.2', 'HTTP_X_FORWARDED_FOR' => '198.51.100.1', 'HTTP_X_FORWARDED_PROTO' => 'https']);

        self::assertSame('198.51.100.1', $request->ip());
        self::assertTrue($request->isSecure());
    }

    public function testFallsBackToTheLastTrustedHop(): void
    {
        self::trust('10.0.0.0/8');
        // Every hop is trusted (a sidecar talking to the app): the leftmost one is the client.
        self::assertSame('10.0.0.9', self::request(['REMOTE_ADDR' => '10.0.0.2', 'HTTP_X_FORWARDED_FOR' => '10.0.0.9'])->ip());
        // No header at all.
        self::assertSame('10.0.0.2', self::request(['REMOTE_ADDR' => '10.0.0.2'])->ip());
        // Garbage stops the walk; nothing to its left is believed.
        self::assertSame('203.0.113.9', self::request(['REMOTE_ADDR' => '10.0.0.2', 'HTTP_X_FORWARDED_FOR' => '198.51.100.1, not-an-ip, 203.0.113.9'])->ip());
        self::assertSame('10.0.0.2', self::request(['REMOTE_ADDR' => '10.0.0.2', 'HTTP_X_FORWARDED_FOR' => '198.51.100.1, unknown'])->ip());
    }

    public function testIpv6ProxiesAndClients(): void
    {
        self::trust('fd00::/8,::1');
        self::assertSame('2001:db8::5', self::request(['REMOTE_ADDR' => 'fd12::1', 'HTTP_X_FORWARDED_FOR' => '2001:db8::7, 2001:db8::5'])->ip());
        self::assertSame('2001:db8::5', self::request(['REMOTE_ADDR' => '::1', 'HTTP_X_FORWARDED_FOR' => '2001:db8::5'])->ip());
    }

    public function testRateLimitsAreChargedToTheClientsIpv6Network(): void
    {
        self::trust('fd00::/8');
        self::assertSame('2001:db8:0:5::/64', self::request(['REMOTE_ADDR' => 'fd12::1', 'HTTP_X_FORWARDED_FOR' => '2001:db8:0:5:a:b:c:d'])->rateKey());
        self::assertSame('203.0.113.7', self::request(['REMOTE_ADDR' => '203.0.113.7'])->rateKey());
    }

    public function testMalformedProxyEntriesAreIgnored(): void
    {
        self::trust('nonsense, 10.0.0.0/99, 10.0.0.0/8');
        self::assertSame('198.51.100.1', self::request(['REMOTE_ADDR' => '10.0.0.2', 'HTTP_X_FORWARDED_FOR' => '198.51.100.1'])->ip());
        self::trust('nonsense');
        self::assertSame('10.0.0.2', self::request(['REMOTE_ADDR' => '10.0.0.2', 'HTTP_X_FORWARDED_FOR' => '198.51.100.1'])->ip());
    }
}
