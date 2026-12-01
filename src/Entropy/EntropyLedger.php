<?php

declare(strict_types=1);

namespace Deost\Ams\Entropy;

use Deost\Ams\Support\Database;
use PDO;

/**
 * The public entropy ledger: every signed random.org batch AMS ever received.
 *
 * random.org numbers signed responses per API key with consecutive serial numbers.
 * Publishing every batch (and which chunks were consumed) lets anyone check that
 * no batch was hidden, duplicated or cherry-picked.
 */
final class EntropyLedger
{
    public function __construct(private readonly PDO $pdo)
    {
    }

    public function store(EntropyBatch $batch, int $chunks): void
    {
        $this->pdo->prepare(
            'INSERT INTO entropy_batches (serial, random_json, signature, completion_time, bytes, chunks) VALUES (?, ?, ?, ?, ?, ?)'
        )->execute([$batch->serial, $batch->randomJson, $batch->signature, $batch->completionTime, strlen($batch->bytes), $chunks]);
    }

    /** @return array{serial: int, random_json: string, signature: string, completion_time: string}|null */
    public function find(int $serial): ?array
    {
        $stmt = $this->pdo->prepare('SELECT serial, random_json, signature, completion_time FROM entropy_batches WHERE serial = ?');
        $stmt->execute([$serial]);
        $row = $stmt->fetch();

        return $row === false ? null : [
            'serial' => (int) $row['serial'],
            'random_json' => $row['random_json'],
            'signature' => $row['signature'],
            'completion_time' => $row['completion_time'],
        ];
    }

    /**
     * Newest batches first, each with the chunk indices already consumed by conversation keys.
     *
     * @return list<array<string, mixed>>
     */
    public function page(int $offset, int $limit): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT b.serial, b.random_json, b.signature, b.completion_time, b.bytes, b.chunks, b.fetched_at,
                    GROUP_CONCAT(e.entropy_index ORDER BY e.entropy_index) AS used
             FROM entropy_batches b
             LEFT JOIN conversation_epochs e ON e.entropy_serial = b.serial
             GROUP BY b.serial
             ORDER BY b.serial DESC
             LIMIT ? OFFSET ?'
        );
        $stmt->bindValue(1, $limit, PDO::PARAM_INT);
        $stmt->bindValue(2, $offset, PDO::PARAM_INT);
        $stmt->execute();

        return array_values(array_map(static fn (array $r) => [
            'serial' => (int) $r['serial'],
            'completion_time' => $r['completion_time'],
            'fetched_at' => $r['fetched_at'],
            'bytes' => (int) $r['bytes'],
            'chunks' => (int) $r['chunks'],
            'used_chunks' => $r['used'] === null ? [] : array_map('intval', explode(',', $r['used'])),
            'random' => $r['random_json'],
            'signature' => $r['signature'],
        ], $stmt->fetchAll()));
    }

    /** @return array{batches: int, bytes: int, first_serial: int|null, last_serial: int|null, missing_serials: int, keys_seeded: int} */
    public function summary(): array
    {
        $row = Database::run($this->pdo,
            'SELECT COUNT(*) AS batches, COALESCE(SUM(bytes), 0) AS bytes, MIN(serial) AS first_serial, MAX(serial) AS last_serial FROM entropy_batches'
        )->fetch();
        $seeded = (int) Database::run($this->pdo, 'SELECT COUNT(*) FROM conversation_epochs WHERE entropy_serial IS NOT NULL')->fetchColumn();
        $batches = (int) $row['batches'];
        $first = $row['first_serial'] === null ? null : (int) $row['first_serial'];
        $last = $row['last_serial'] === null ? null : (int) $row['last_serial'];

        return [
            'batches' => $batches,
            'bytes' => (int) $row['bytes'],
            'first_serial' => $first,
            'last_serial' => $last,
            // Serials consumed by this API key outside AMS (e.g. manual tests) show up as gaps.
            'missing_serials' => $first === null ? 0 : ($last - $first + 1) - $batches,
            'keys_seeded' => $seeded,
        ];
    }
}
