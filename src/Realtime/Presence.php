<?php

declare(strict_types=1);

namespace Deost\Ams\Realtime;

/**
 * "Who is online" with expiring Redis keys. Every open event stream refreshes the
 * caller's key; when the last tab closes, the key simply expires.
 */
final class Presence
{
    private const PREFIX = 'ams:presence:';

    public function __construct(
        private readonly \Redis $redis,
        private readonly int $ttlSeconds = 45,
    ) {
    }

    /** Refresh presence. Returns true if the user just came online. */
    public function heartbeat(int $userId): bool
    {
        $key = self::PREFIX . $userId;
        $cameOnline = (bool) $this->redis->set($key, (string) time(), ['nx', 'ex' => $this->ttlSeconds]);

        if (!$cameOnline) {
            $this->redis->expire($key, $this->ttlSeconds);
        }

        return $cameOnline;
    }

    /**
     * @param list<int> $userIds
     * @return list<int> the subset that is online
     */
    public function online(array $userIds): array
    {
        $userIds = array_values(array_unique(array_map('intval', $userIds)));
        if ($userIds === []) {
            return [];
        }

        $values = $this->redis->mGet(array_map(static fn (int $id) => self::PREFIX . $id, $userIds));

        return array_values(array_filter(
            $userIds,
            static fn (int $id, int $i) => is_array($values) && ($values[$i] ?? false) !== false,
            ARRAY_FILTER_USE_BOTH,
        ));
    }
}
