<?php

declare(strict_types=1);

namespace Deost\Ams\Federation;

use PDO;

/**
 * Server-to-server deliveries waiting to go out.
 *
 * Rows are ordered per stream, one stream per destination and conversation, so a
 * message never overtakes the commit or Welcome it depends on, while a conversation
 * stuck on one peer does not hold up the others. A failed row parks its stream with a
 * growing delay, at most five minutes; a row still failing MAX_AGE_SECONDS after it was
 * queued is dropped and logged. The limit is a time, not a number of attempts, so a peer
 * that is down overnight or for a weekend gets everything when it is back.
 *
 * Several workers may run against one database: a worker claims a stream's head row
 * by pushing its next attempt a lease ahead, so two workers never send it at once.
 */
final class Outbox
{
    public const MAX_AGE_SECONDS = 7 * 86400;

    /** How long a claimed row stays invisible to other workers, in seconds. */
    public const LEASE_SECONDS = 30;

    public function __construct(private readonly PDO $pdo)
    {
    }

    /**
     * @param string $stream ordering key: deliveries on one stream go out in order
     * @param array<string, mixed> $body
     */
    public function enqueue(string $fromHost, string $toHost, string $stream, string $path, array $body): void
    {
        $this->pdo->prepare('INSERT INTO federation_outbox (from_host, host, stream, path, body) VALUES (?, ?, ?, ?, ?)')
            ->execute([$fromHost, $toHost, $toHost . '|' . $stream, $path, json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)]);
    }

    /**
     * Claim the head row of up to $limit streams that are due, oldest first. A stream
     * whose head is not due (waiting out a retry, or leased by another worker) is
     * skipped as a whole, which is what keeps its order.
     *
     * @return list<array{id: int, host: string, stream: string, path: string, body: array<string, mixed>, attempts: int, age: int}>
     */
    public function claim(string $fromHost, int $limit = 100): array
    {
        $heads = $this->pdo->prepare(
            'SELECT o.id FROM federation_outbox o
             JOIN (SELECT stream, MIN(id) AS head FROM federation_outbox WHERE from_host = ? GROUP BY stream) h ON h.head = o.id
             WHERE o.next_attempt_at <= NOW(3) ORDER BY o.id LIMIT ' . max(1, $limit)
        );
        $heads->execute([$fromHost]);
        $lease = $this->pdo->prepare('UPDATE federation_outbox SET next_attempt_at = NOW(3) + INTERVAL ' . self::LEASE_SECONDS . ' SECOND WHERE id = ? AND next_attempt_at <= NOW(3)');
        $load = $this->pdo->prepare('SELECT id, host, stream, path, body, attempts, TIMESTAMPDIFF(SECOND, created_at, NOW(3)) AS age FROM federation_outbox WHERE id = ?');
        $out = [];
        foreach ($heads->fetchAll(PDO::FETCH_COLUMN) as $id) {
            // Only the worker whose update matched owns the row this round.
            $lease->execute([(int) $id]);
            if ($lease->rowCount() !== 1) {
                continue;
            }
            $load->execute([(int) $id]);
            $row = $load->fetch();
            if ($row === false) {
                continue;
            }
            $body = json_decode((string) $row['body'], true);
            $out[] = ['id' => (int) $row['id'], 'host' => (string) $row['host'], 'stream' => (string) $row['stream'], 'path' => (string) $row['path'], 'body' => is_array($body) ? $body : [], 'attempts' => (int) $row['attempts'], 'age' => (int) $row['age']];
        }

        return $out;
    }

    public function delete(int $id): void
    {
        $this->pdo->prepare('DELETE FROM federation_outbox WHERE id = ?')->execute([$id]);
    }

    /** Give back a claimed row that was not attempted, so it is due again at once. */
    public function release(int $id): void
    {
        $this->pdo->prepare('UPDATE federation_outbox SET next_attempt_at = NOW(3) WHERE id = ?')->execute([$id]);
    }

    /** Record a failed attempt; the next try waits 2^attempts seconds, at most five minutes. */
    public function failed(int $id, int $attempts, string $error): void
    {
        $delay = min(300, 2 ** min(8, $attempts));
        $this->pdo->prepare('UPDATE federation_outbox SET attempts = ?, last_error = ?, next_attempt_at = NOW(3) + INTERVAL ? SECOND WHERE id = ?')
            ->execute([$attempts, mb_substr($error, 0, 2000), $delay, $id]);
    }

    public function pending(string $fromHost): int
    {
        $stmt = $this->pdo->prepare('SELECT COUNT(*) FROM federation_outbox WHERE from_host = ?');
        $stmt->execute([$fromHost]);

        return (int) $stmt->fetchColumn();
    }

    /**
     * What is waiting for each peer, oldest first: how many rows, how long the oldest has
     * waited, the most attempts any row has had, and the error of its oldest failing row.
     *
     * @return list<array{host: string, pending: int, oldest_seconds: int, attempts: int, last_error: ?string}>
     */
    public function backlog(string $fromHost): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT host, COUNT(*) AS pending, MAX(TIMESTAMPDIFF(SECOND, created_at, NOW(3))) AS oldest_seconds, MAX(attempts) AS attempts,
                    (SELECT e.last_error FROM federation_outbox e WHERE e.from_host = o.from_host AND e.host = o.host AND e.last_error IS NOT NULL
                     ORDER BY e.id LIMIT 1) AS last_error
             FROM federation_outbox o WHERE from_host = ? GROUP BY from_host, host ORDER BY oldest_seconds DESC, host'
        );
        $stmt->execute([$fromHost]);

        return array_values(array_map(static fn (array $r) => [
            'host' => (string) $r['host'],
            'pending' => (int) $r['pending'],
            'oldest_seconds' => (int) $r['oldest_seconds'],
            'attempts' => (int) $r['attempts'],
            'last_error' => $r['last_error'] === null ? null : (string) $r['last_error'],
        ], $stmt->fetchAll(PDO::FETCH_ASSOC)));
    }
}
