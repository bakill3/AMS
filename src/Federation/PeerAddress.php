<?php

declare(strict_types=1);

namespace Deost\Ams\Federation;

use Deost\Ams\Support\IpAddress;

/**
 * Where this server may connect when it talks to another server.
 *
 * Any unauthenticated request can name a host and make this server fetch its server
 * document, so the host is resolved here and refused unless every address it resolves
 * to is ordinary public unicast. The transport then connects to the address that was
 * checked, not to whatever a second lookup returns, so a name cannot pass the check and
 * then rebind to an internal address.
 *
 * Loopback, private (RFC 1918, carrier-grade NAT) and unique-local addresses are allowed
 * only with $allowPrivate, for development stacks where servers reach each other on
 * localhost or a Docker network. Link-local (including cloud metadata), multicast,
 * unspecified and reserved addresses are refused even then.
 */
final class PeerAddress
{
    private const PRIVATE_KINDS = [IpAddress::LOOPBACK, IpAddress::PRIVATE, IpAddress::UNIQUE_LOCAL];

    /** @var \Closure(string): list<string> */
    private readonly \Closure $resolver;

    /** @param (callable(string): list<string>)|null $resolver host name => addresses; the system resolver by default */
    public function __construct(private readonly bool $allowPrivate = false, ?callable $resolver = null)
    {
        $this->resolver = $resolver !== null ? \Closure::fromCallable($resolver) : self::systemResolve(...);
    }

    /**
     * The address to connect to for a host (optionally with :port, or a bracketed IPv6
     * literal). Throws when the host does not resolve or resolves anywhere it must not.
     */
    public function pin(string $host): string
    {
        return $this->pinAll($host)[0];
    }

    /**
     * Every address the host resolves to, all checked; curl may try each in turn.
     *
     * @return non-empty-list<string>
     */
    public function pinAll(string $host): array
    {
        $name = strtolower(trim($host));
        if (preg_match('/^\[([0-9a-f:.]+)\](?::\d+)?$/', $name, $m) === 1) {
            $name = $m[1];
        } elseif (substr_count($name, ':') === 1) {
            $name = explode(':', $name)[0];
        }
        $literal = IpAddress::normalise($name);
        if ($literal !== null) {
            $addresses = [$literal];
        } elseif ($name === 'localhost' || str_ends_with($name, '.localhost')) {
            // RFC 6761: always loopback, whatever a resolver says; both families, as curl would try.
            $addresses = ['127.0.0.1', '::1'];
        } else {
            $addresses = ($this->resolver)($name);
        }
        $pinned = [];
        foreach ($addresses as $address) {
            $ip = IpAddress::normalise($address);
            if ($ip === null) {
                throw new FederationException("{$name} resolves to something that is not an address.");
            }
            $kind = IpAddress::classify($ip);
            if ($kind !== IpAddress::PUBLIC && !($this->allowPrivate && in_array($kind, self::PRIVATE_KINDS, true))) {
                throw new FederationException("This server refuses to contact {$name}: it resolves to a {$kind} address.");
            }
            $pinned[] = $ip;
        }
        if ($pinned === []) {
            throw new FederationException("{$name} does not resolve.");
        }

        return array_values(array_unique($pinned));
    }

    /**
     * IPv4 through the system resolver (which honours the hosts file), IPv6 from DNS.
     *
     * @return list<string>
     */
    private static function systemResolve(string $name): array
    {
        $out = [];
        $v4 = @gethostbynamel($name);
        foreach (is_array($v4) ? $v4 : [] as $ip) {
            $out[] = $ip;
        }
        $v6 = @dns_get_record($name, DNS_AAAA);
        foreach (is_array($v6) ? $v6 : [] as $record) {
            if (is_string($record['ipv6'] ?? null)) {
                $out[] = $record['ipv6'];
            }
        }

        return $out;
    }
}
