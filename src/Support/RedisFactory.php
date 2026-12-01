<?php

declare(strict_types=1);

namespace Deost\Ams\Support;

final class RedisFactory
{
    public static function connect(): \Redis
    {
        $redis = new \Redis();
        // A generous read timeout so blocking XREADs used by the event stream never trip it.
        $redis->connect(Env::get('REDIS_HOST') ?? '127.0.0.1', Env::int('REDIS_PORT', 6379), 2.0, null, 100, 30.0);

        $password = Env::get('REDIS_PASSWORD');
        if ($password !== null) {
            $redis->auth($password);
        }

        return $redis;
    }
}
