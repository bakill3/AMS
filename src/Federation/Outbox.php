<?php

declare(strict_types=1);

namespace Deost\Ams\Federation;

use PDO;

/**
 * Server-to-server deliveries waiting to go out. Rows are delivered per destination in
 * the order they were queued, so a message never overtakes the commit or welcome it
 * depends on. A failed row holds up the rows behind it for the same host and is
 * retried with a growing delay; after MAX_ATTEMPTS it is dropped and logged.
 */
final class Outbox
{
    public const MAX_ATTEMPTS = 40;

    public function __construct(private readonly PDO $pdo)
    {
    }

    /** @param array<string, mixed> $body */
    public function enqueue(string $fromHost, string $toHost, string $path, array $body): void
    {
        $this->pdo->prepare('INSERT INTO federation_outbox (from_host, host, path, body) VALUES (?, ?, ?, ?)')
            ->execute([$fromHost, $toHost, $path, json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)]);
    }

    /**
     * Due rows for one sending identity, oldest first.
     *
     * @return list<array{id: int, host: string, path: string, body: array<string, mixed>, attempts: int}>
     */
    public function due(string $fromHost, int $limit = 100): array
    {
        $stmt = $this->pdo->prepare('SELECT id, host, path, body, attempts FROM federation_outbox WHERE from_host = ? AND next_attempt_at <= NOW(3) ORDER BY id LIMIT ' . max(1, $limit));
        $stmt->execute([$fromHost]);
        $out = [];
        foreach ($stmt->fetchAll() as $row) {
            $body = json_decode((string) $row['body'], true);
            $out[] = ['id' => (int) $row['id'], 'host' => (string) $row['host'], 'path' => (string) $row['path'], 'body' => is_array($body) ? $body : [], 'attempts' => (int) $row['attempts']];
        }

        return $out;
    }

    /**
     * Hosts that have a row queued but not yet due, so a pass can keep their order.
     *
     * @return list<string>
     */
    public function blockedHosts(string $fromHost): array
    {
        $stmt = $this->pdo->prepare('SELECT DISTINCT host FROM federation_outbox WHERE from_host = ? AND next_attempt_at > NOW(3)');
        $stmt->execute([$fromHost]);

        return array_values(array_map(static fn ($h) => (string) $h, $stmt->fetchAll(PDO::FETCH_COLUMN)));
    }

    public function delete(int $id): void
    {
        $this->pdo->prepare('DELETE FROM federation_outbox WHERE id = ?')->execute([$id]);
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
}
