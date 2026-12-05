<?php

declare(strict_types=1);

namespace Deost\Ams\Mls;

use Deost\Ams\Http\HttpError;
use Deost\Ams\Support\RateLimiter;

/**
 * Limits on claiming key packages.
 *
 * A claim takes one package from every device of each person it names, and a device
 * tops its pool up only while one of its tabs is open (to 20 when it falls below 10).
 * Without a limit one account, or one peer server, could empty everyone's pool and
 * keep them out of new groups until they came back online.
 *
 * Limits are per claimant and person, plus a total per claimant. One claimant takes at
 * most one full pool from a person per hour, and the limit is the claimant's own, so
 * nobody can use it to lock a person out of other people's groups. Claiming one's own
 * devices is free: open tabs do it once per group whenever the account adds a device.
 * A refused claim takes nothing.
 */
final class KeyPackageThrottle
{
    /** Claims of one person by one account per window: one device's full pool. */
    public const PER_PERSON = 20;
    /** People named by one account per window, across all claims. */
    public const PER_ACCOUNT = 500;
    /** Claims of one local person by one peer server per window; it speaks for all its users. */
    public const PER_PEER_PERSON = 40;
    /** People named by one peer server per window. */
    public const PER_PEER = 2000;
    public const WINDOW = 3600;

    public function __construct(private readonly RateLimiter $limiter)
    {
    }

    /**
     * An account on this server claims for the named people (user ids or remote addresses).
     *
     * @param list<string> $people
     */
    public function local(int $claimerId, array $people): void
    {
        $this->charge("kp:u{$claimerId}", $people, self::PER_PERSON, self::PER_ACCOUNT, 'You are adding people very quickly. Try again in a little while.');
    }

    /**
     * A peer server claims for local people on behalf of one of its users.
     *
     * @param list<string> $people
     */
    public function remote(string $host, array $people): void
    {
        $this->charge("kp:h{$host}", $people, self::PER_PEER_PERSON, self::PER_PEER, 'This server is claiming key packages too quickly. Try again later.');
    }

    /** @param list<string> $people */
    private function charge(string $claimant, array $people, int $perPerson, int $total, string $message): void
    {
        $people = array_values(array_unique($people));
        if ($people === []) {
            return;
        }
        // Check everything first so a refused claim charges nothing.
        if ($this->limiter->count("{$claimant}:all") + count($people) > $total) {
            throw new HttpError(429, $message);
        }
        foreach ($people as $person) {
            if ($this->limiter->count("{$claimant}:{$person}") >= $perPerson) {
                throw new HttpError(429, $message);
            }
        }
        foreach ($people as $person) {
            $this->limiter->hit("{$claimant}:{$person}", self::WINDOW);
        }
        $this->limiter->hit("{$claimant}:all", self::WINDOW, count($people));
    }
}
