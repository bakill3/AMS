<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Unit\Support;

use Deost\Ams\Support\IpAddress;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class IpAddressTest extends TestCase
{
    /** @return iterable<string, array{string, string}> */
    public static function classified(): iterable
    {
        yield 'public v4' => ['93.184.216.34', IpAddress::PUBLIC];
        yield 'public v4 edge before 10/8' => ['9.255.255.255', IpAddress::PUBLIC];
        yield 'public v4 edge after 172.16/12' => ['172.32.0.1', IpAddress::PUBLIC];
        yield 'loopback' => ['127.0.0.1', IpAddress::LOOPBACK];
        yield 'loopback range' => ['127.8.9.10', IpAddress::LOOPBACK];
        yield '10/8' => ['10.200.0.1', IpAddress::PRIVATE];
        yield '172.16/12' => ['172.31.255.254', IpAddress::PRIVATE];
        yield '192.168/16' => ['192.168.1.1', IpAddress::PRIVATE];
        yield 'carrier-grade NAT' => ['100.64.0.1', IpAddress::PRIVATE];
        yield 'link-local, cloud metadata' => ['169.254.169.254', IpAddress::LINK_LOCAL];
        yield 'multicast v4' => ['224.0.0.251', IpAddress::MULTICAST];
        yield 'unspecified v4' => ['0.0.0.0', IpAddress::UNSPECIFIED];
        yield 'this network' => ['0.1.2.3', IpAddress::UNSPECIFIED];
        yield 'broadcast' => ['255.255.255.255', IpAddress::RESERVED];
        yield 'class E' => ['240.0.0.1', IpAddress::RESERVED];
        yield 'documentation v4' => ['192.0.2.10', IpAddress::RESERVED];
        yield 'public v6' => ['2606:4700::1111', IpAddress::PUBLIC];
        yield 'loopback v6' => ['::1', IpAddress::LOOPBACK];
        yield 'unspecified v6' => ['::', IpAddress::UNSPECIFIED];
        yield 'link-local v6' => ['fe80::1', IpAddress::LINK_LOCAL];
        yield 'unique-local fc' => ['fc00::1', IpAddress::UNIQUE_LOCAL];
        yield 'unique-local fd' => ['fd12:3456::1', IpAddress::UNIQUE_LOCAL];
        yield 'multicast v6' => ['ff02::1', IpAddress::MULTICAST];
        yield 'documentation v6' => ['2001:db8::1', IpAddress::RESERVED];
        yield 'mapped loopback' => ['::ffff:127.0.0.1', IpAddress::LOOPBACK];
        yield 'mapped loopback in hex' => ['::ffff:7f00:1', IpAddress::LOOPBACK];
        yield 'mapped private' => ['::ffff:10.0.0.1', IpAddress::PRIVATE];
        yield 'mapped metadata' => ['::ffff:169.254.169.254', IpAddress::LINK_LOCAL];
        yield 'mapped public' => ['::ffff:93.184.216.34', IpAddress::PUBLIC];
        yield 'IPv4-compatible (deprecated)' => ['::127.0.0.1', IpAddress::RESERVED];
        yield 'NAT64 to loopback' => ['64:ff9b::7f00:1', IpAddress::LOOPBACK];
        yield 'NAT64 to public' => ['64:ff9b::5db8:d822', IpAddress::PUBLIC];
        yield '6to4 to private' => ['2002:c0a8:0101::1', IpAddress::PRIVATE];
    }

    #[DataProvider('classified')]
    public function testClassifiesAddresses(string $ip, string $kind): void
    {
        self::assertSame($kind, IpAddress::classify($ip));
        self::assertSame($kind === IpAddress::PUBLIC, IpAddress::isPublic($ip));
    }

    public function testRejectsWhatIsNotAnAddress(): void
    {
        foreach (['', 'localhost', '1.2.3', '1.2.3.4.5', '256.1.1.1', 'fe80::1%eth0', '::ffff:1.2.3.4.5', ' '] as $bad) {
            self::assertNull(IpAddress::normalise($bad), $bad);
            self::assertFalse(IpAddress::isPublic($bad), $bad);
        }
        $this->expectException(\InvalidArgumentException::class);
        IpAddress::classify('example.org');
    }

    public function testRateKeysGroupIpv6ByNetwork(): void
    {
        self::assertSame('2001:db8:1:2::/64', IpAddress::rateKey('2001:db8:1:2::1'));
        self::assertSame('2001:db8:1:2::/64', IpAddress::rateKey('2001:0db8:0001:0002:ffff:ffff:ffff:ffff'));
        self::assertNotSame(IpAddress::rateKey('2001:db8:1:2::1'), IpAddress::rateKey('2001:db8:1:3::1'));
        self::assertSame('203.0.113.7', IpAddress::rateKey('203.0.113.7'), 'IPv4 addresses stay as they are');
        self::assertSame('203.0.113.7', IpAddress::rateKey('::ffff:203.0.113.7'), 'mapped IPv4 is IPv4');
        self::assertSame('not-an-ip', IpAddress::rateKey('not-an-ip'), 'anything else is left alone');
        self::assertSame('2001:db8:1:2::/64', IpAddress::rateKey(IpAddress::rateKey('2001:db8:1:2::9')), 'a key maps to itself');
    }

    public function testCidrMatching(): void
    {
        self::assertTrue(IpAddress::inCidr('10.1.2.3', '10.0.0.0/8'));
        self::assertFalse(IpAddress::inCidr('11.0.0.1', '10.0.0.0/8'));
        self::assertTrue(IpAddress::inCidr('172.20.0.1', '172.16.0.0/12'));
        self::assertFalse(IpAddress::inCidr('172.32.0.1', '172.16.0.0/12'));
        self::assertTrue(IpAddress::inCidr('192.168.1.10', '192.168.1.10'));
        self::assertFalse(IpAddress::inCidr('192.168.1.11', '192.168.1.10'));
        self::assertTrue(IpAddress::inCidr('::ffff:10.0.0.1', '10.0.0.0/8'), 'mapped addresses match IPv4 blocks');
        self::assertTrue(IpAddress::inCidr('10.0.0.1', '::ffff:10.0.0.0/104'), 'and mapped blocks match IPv4 addresses');
        self::assertTrue(IpAddress::inCidr('fd00::5', 'fd00::/8'));
        self::assertFalse(IpAddress::inCidr('fe00::5', 'fd00::/8'));
        self::assertTrue(IpAddress::inCidr('1.2.3.4', '0.0.0.0/0'));
        self::assertFalse(IpAddress::inCidr('::1', '0.0.0.0/0'), 'families never match each other');
        self::assertFalse(IpAddress::inCidr('10.0.0.1', '10.0.0.0/33'));
        self::assertFalse(IpAddress::inCidr('10.0.0.1', 'ten/8'));
    }
}
