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
        $redisKey = 'ams:rl:' . $key;
        $hits = (int) $this->redis->incr($redisKey);

        if ($hits === 1) {
            $this->redis->expire($redisKey, $windowSeconds);
        }

        return $hits <= $maxAttempts;
    }
}
