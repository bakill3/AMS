<?php

declare(strict_types=1);

namespace Deost\Ams\Support;

/**
 * IPv4 and IPv6 address parsing, CIDR matching and classification.
 *
 * IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) are treated as the IPv4 address they
 * carry everywhere, so a mapped loopback is loopback and matches 127.0.0.0/8.
 */
final class IpAddress
{
    public const PUBLIC = 'public';
    public const LOOPBACK = 'loopback';
    public const PRIVATE = 'private';
    public const LINK_LOCAL = 'link-local';
    public const UNIQUE_LOCAL = 'unique-local';
    public const MULTICAST = 'multicast';
    public const UNSPECIFIED = 'unspecified';
    public const RESERVED = 'reserved';

    /**
     * Ranges that are not ordinary public unicast, in the order they are checked.
     * IPv6 ranges that embed an IPv4 address (mapped, NAT64, 6to4) are unwrapped before
     * this table is consulted.
     *
     * @var list<array{0: string, 1: string}>
     */
    private const RANGES = [
        ['0.0.0.0/8', self::UNSPECIFIED],
        ['127.0.0.0/8', self::LOOPBACK],
        ['10.0.0.0/8', self::PRIVATE],
        ['172.16.0.0/12', self::PRIVATE],
        ['192.168.0.0/16', self::PRIVATE],
        ['100.64.0.0/10', self::PRIVATE],
        ['169.254.0.0/16', self::LINK_LOCAL],
        ['224.0.0.0/4', self::MULTICAST],
        ['192.0.0.0/24', self::RESERVED],
        ['192.0.2.0/24', self::RESERVED],
        ['198.18.0.0/15', self::RESERVED],
        ['198.51.100.0/24', self::RESERVED],
        ['203.0.113.0/24', self::RESERVED],
        ['240.0.0.0/4', self::RESERVED],
        ['::/128', self::UNSPECIFIED],
        ['::1/128', self::LOOPBACK],
        ['::/96', self::RESERVED],
        ['fe80::/10', self::LINK_LOCAL],
        ['fec0::/10', self::RESERVED],
        ['fc00::/7', self::UNIQUE_LOCAL],
        ['ff00::/8', self::MULTICAST],
        ['100::/64', self::RESERVED],
        ['2001::/23', self::RESERVED],
        ['2001:db8::/32', self::RESERVED],
    ];

    /** The address in canonical text form, or null when it is not an IP address. */
    public static function normalise(string $ip): ?string
    {
        $packed = self::pack($ip);

        return $packed === null ? null : (string) inet_ntop($packed);
    }

    /** Packed bytes, with IPv4-mapped IPv6 reduced to the 4 IPv4 bytes. */
    private static function pack(string $ip): ?string
    {
        $ip = trim($ip);
        if ($ip === '' || strlen($ip) > 45 || str_contains($ip, '%')) {
            return null;
        }
        $packed = @inet_pton($ip);
        if (!is_string($packed)) {
            return null;
        }
        if (strlen($packed) === 16 && str_starts_with($packed, str_repeat("\0", 10) . "\xff\xff")) {
            return substr($packed, 12);
        }

        return $packed;
    }

    /**
     * The key per-address rate limits are charged to. An IPv4 address is its own key; an
     * IPv6 address is keyed by its /64, the smallest network a host is usually given, so
     * walking through the addresses of one network does not reset any limit. Anything
     * that is not an address (including a key this returned) comes back unchanged.
     */
    public static function rateKey(string $ip): string
    {
        $packed = self::pack($ip);
        if ($packed === null) {
            return $ip;
        }
        if (strlen($packed) === 4) {
            return (string) inet_ntop($packed);
        }

        return inet_ntop(substr($packed, 0, 8) . str_repeat("\0", 8)) . '/64';
    }

    public static function isIpv6(string $ip): bool
    {
        $packed = self::pack($ip);

        return $packed !== null && strlen($packed) === 16;
    }

    /**
     * A parsed CIDR block (an address alone is a /32 or /128), or null when malformed.
     *
     * @return array{0: string, 1: int}|null packed network, prefix length
     */
    public static function parseCidr(string $cidr): ?array
    {
        $cidr = trim($cidr);
        $prefix = null;
        if (str_contains($cidr, '/')) {
            [$cidr, $bits] = explode('/', $cidr, 2);
            if (!ctype_digit($bits)) {
                return null;
            }
            $prefix = (int) $bits;
        }
        $raw = @inet_pton(trim($cidr));
        if (!is_string($raw)) {
            return null;
        }
        $max = strlen($raw) * 8;
        $prefix ??= $max;
        if ($prefix > $max) {
            return null;
        }
        // A mapped IPv4 block (::ffff:10.0.0.0/104) is the same as 10.0.0.0/8.
        if ($max === 128 && $prefix >= 96 && str_starts_with($raw, str_repeat("\0", 10) . "\xff\xff")) {
            return [substr($raw, 12), $prefix - 96];
        }

        return [$raw, $prefix];
    }

    /** @param array{0: string, 1: int} $block */
    private static function packedIn(string $packed, array $block): bool
    {
        [$network, $prefix] = $block;
        if (strlen($packed) !== strlen($network)) {
            return false;
        }
        $bytes = intdiv($prefix, 8);
        if (strncmp($packed, $network, $bytes) !== 0) {
            return false;
        }
        $rest = $prefix % 8;
        if ($rest === 0) {
            return true;
        }
        $mask = (0xff << (8 - $rest)) & 0xff;

        return (ord($packed[$bytes]) & $mask) === (ord($network[$bytes]) & $mask);
    }

    public static function inCidr(string $ip, string $cidr): bool
    {
        $packed = self::pack($ip);
        $block = self::parseCidr($cidr);

        return $packed !== null && $block !== null && self::packedIn($packed, $block);
    }

    /**
     * Parse a comma or space separated list of addresses and CIDR blocks. Malformed
     * entries are dropped, so a typo trusts less, never more.
     *
     * @return list<array{0: string, 1: int}>
     */
    public static function parseCidrList(string $list): array
    {
        $out = [];
        foreach (preg_split('/[\s,]+/', $list, -1, PREG_SPLIT_NO_EMPTY) ?: [] as $entry) {
            $block = self::parseCidr($entry);
            if ($block !== null) {
                $out[] = $block;
            }
        }

        return $out;
    }

    /** @param list<array{0: string, 1: int}> $blocks */
    public static function inAny(string $ip, array $blocks): bool
    {
        $packed = self::pack($ip);
        if ($packed === null) {
            return false;
        }
        foreach ($blocks as $block) {
            if (self::packedIn($packed, $block)) {
                return true;
            }
        }

        return false;
    }

    /**
     * What kind of address this is: one of the class constants. Throws for something
     * that is not an IP address.
     */
    public static function classify(string $ip): string
    {
        $packed = self::pack($ip) ?? throw new \InvalidArgumentException('Not an IP address.');
        if (strlen($packed) === 16) {
            // NAT64 (64:ff9b::/96) and 6to4 (2002::/16) reach the IPv4 address they embed.
            if (self::packedIn($packed, self::block('64:ff9b::/96'))) {
                $packed = substr($packed, 12);
            } elseif (self::packedIn($packed, self::block('2002::/16'))) {
                $packed = substr($packed, 2, 4);
            }
        }
        foreach (self::RANGES as [$cidr, $kind]) {
            if (self::packedIn($packed, self::block($cidr))) {
                return $kind;
            }
        }

        return self::PUBLIC;
    }

    /** @return array{0: string, 1: int} */
    private static function block(string $cidr): array
    {
        return self::parseCidr($cidr) ?? throw new \LogicException("Bad built-in range {$cidr}.");
    }

    public static function isPublic(string $ip): bool
    {
        return self::pack($ip) !== null && self::classify($ip) === self::PUBLIC;
    }
}
