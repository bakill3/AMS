<?php

declare(strict_types=1);

namespace Deost\Ams\Support;

/**
 * Fixed-window rate limiter on Redis.
 */
final class RateLimiter
{
    public function __construct(private readonly \Redis $redis)
    {
    }

    public function attempt(string $key, int $maxAttempts, int $windowSeconds): bool
    {
        return $this->hit($key, $windowSeconds) <= $maxAttempts;
    }

    /** Hits recorded under a key in its current window, without adding one. */
    public function count(string $key): int
    {
        return (int) $this->redis->get('ams:rl:' . $key);
    }

    /** Record a hit (or `$by` of them); the window starts with the first one. */
    public function hit(string $key, int $windowSeconds, int $by = 1): int
    {
        $redisKey = 'ams:rl:' . $key;
        $hits = (int) $this->redis->incrBy($redisKey, $by);
        if ($hits === $by) {
            $this->redis->expire($redisKey, $windowSeconds);
        }

        return $hits;
    }

    /**
     * Take one of `$max` slots under a key. The increment comes first, so concurrent
     * callers cannot all see the same free slot; one that finds them taken gives its
     * increment back and gets false.
     */
    public function reserve(string $key, int $max, int $windowSeconds): bool
    {
        if ($this->hit($key, $windowSeconds) <= $max) {
            return true;
        }
        $this->release($key);

        return false;
    }

    /** Give back one slot taken with reserve() or hit(), if the window has not ended. */
    public function release(string $key): void
    {
        $this->redis->eval(
            "if redis.call('exists', KEYS[1]) == 1 then return redis.call('decr', KEYS[1]) end return 0",
            ['ams:rl:' . $key],
            1,
        );
    }

    public function clear(string $key): void
    {
        $this->redis->del('ams:rl:' . $key);
    }
}
