<?php

declare(strict_types=1);

namespace Deost\Ams\Realtime;

/**
 * Event-driven fan-out on Redis.
 *
 * Every event is written twice, on purpose:
 *  - XADD to the recipient's capped stream `ams:events:{userId}` - the durable,
 *    replayable record. A client that reconnects with Last-Event-ID resumes exactly
 *    where it left off.
 *  - PUBLISH to `ams:live:{userId}` - instant push for the async realtime server,
 *    which serves every open connection from a single Redis subscription.
 *
 * Events carry ciphertext envelopes only: with end-to-end encryption there is no
 * plaintext anywhere on the server to leak.
 */
final class EventBus
{
    public const STREAM_PREFIX = 'ams:events:';
    public const LIVE_PREFIX = 'ams:live:';

    public function __construct(
        private readonly \Redis $redis,
        private readonly int $maxLength = 1000,
    ) {
    }

    /**
     * @param list<int>            $userIds
     * @param array<string, mixed> $data
     */
    public function publish(array $userIds, string $type, array $data): void
    {
        $payload = json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        foreach (array_unique(array_map('intval', $userIds)) as $userId) {
            $id = $this->redis->xAdd(self::STREAM_PREFIX . $userId, '*', ['type' => $type, 'data' => $payload], $this->maxLength, true);
            if (is_string($id)) {
                $this->redis->publish(self::LIVE_PREFIX . $userId, json_encode(['id' => $id, 'type' => $type, 'data' => $data], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR));
            }
        }
    }

    /**
     * Block for up to $blockMs waiting for events after $lastId.
     *
     * @return list<array{id: string, type: string, data: array<string, mixed>}>
     */
    public function read(int $userId, string $lastId, int $blockMs): array
    {
        $result = $this->redis->xRead([self::STREAM_PREFIX . $userId => $lastId], 100, $blockMs);

        return is_array($result) ? self::decode($result) : [];
    }

    /** The ID of the newest event for a user ("0-0" when the stream is empty). */
    public function latestId(int $userId): string
    {
        $entries = $this->redis->xRevRange(self::STREAM_PREFIX . $userId, '+', '-', 1);

        return is_array($entries) && $entries !== [] ? (string) array_key_first($entries) : '0-0';
    }

    public static function isValidId(?string $id): bool
    {
        return is_string($id) && preg_match('/^\d{1,20}-\d{1,20}$/', $id) === 1;
    }

    /** Compare two stream IDs ("ms-seq"). */
    public static function compareIds(string $a, string $b): int
    {
        [$am, $as] = array_map('intval', explode('-', $a) + [1 => '0']);
        [$bm, $bs] = array_map('intval', explode('-', $b) + [1 => '0']);

        return [$am, $as] <=> [$bm, $bs];
    }

    /**
     * @param array<string, array<string, array<string, string>>> $result
     * @return list<array{id: string, type: string, data: array<string, mixed>}>
     */
    private static function decode(array $result): array
    {
        $events = [];
        foreach ($result as $entries) {
            foreach ($entries as $id => $fields) {
                $data = json_decode((string) ($fields['data'] ?? '{}'), true);
                $events[] = ['id' => (string) $id, 'type' => (string) ($fields['type'] ?? 'unknown'), 'data' => is_array($data) ? $data : []];
            }
        }

        return $events;
    }
}
