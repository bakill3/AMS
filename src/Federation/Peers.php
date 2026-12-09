<?php

declare(strict_types=1);

namespace Deost\Ams\Federation;

use PDO;

/** Pinned identities of other servers: their log key and the last head this server verified. */
final class Peers
{
    public function __construct(private readonly PDO $pdo)
    {
    }

    /** @return array{host: string, log_public_key: non-empty-string, tree_size: int, root_hash: ?string, witnesses: list<string>}|null */
    public function find(string $host): ?array
    {
        $stmt = $this->pdo->prepare('SELECT host, log_public_key, tree_size, root_hash, witness_keys FROM federation_peers WHERE host = ?');
        $stmt->execute([$host]);
        $row = $stmt->fetch();
        if (!$row || !is_string($row['log_public_key']) || $row['log_public_key'] === '') {
            return null;
        }
        $witnesses = (string) $row['witness_keys'];

        return [
            'host' => (string) $row['host'],
            'log_public_key' => $row['log_public_key'],
            'tree_size' => (int) $row['tree_size'],
            'root_hash' => $row['root_hash'] === null ? null : (string) $row['root_hash'],
            'witnesses' => $witnesses === '' ? [] : str_split($witnesses, SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES),
        ];
    }

    public function pin(string $host, string $logPublicKey): void
    {
        $this->pdo->prepare('INSERT INTO federation_peers (host, log_public_key) VALUES (?, ?) ON DUPLICATE KEY UPDATE last_seen_at = NOW(3)')
            ->execute([$host, $logPublicKey]);
    }

    /** @param list<string> $keys raw 32-byte witness keys, the pinned set and any new ones */
    public function pinWitnesses(string $host, array $keys): void
    {
        $this->pdo->prepare('UPDATE federation_peers SET witness_keys = ? WHERE host = ?')->execute([implode('', $keys), $host]);
    }

    public function advance(string $host, int $treeSize, string $rootHash): void
    {
        $this->pdo->prepare('UPDATE federation_peers SET tree_size = ?, root_hash = ?, last_seen_at = NOW(3) WHERE host = ? AND tree_size <= ?')
            ->execute([$treeSize, $rootHash, $host, $treeSize]);
    }

    /**
     * How far this server has read the peer's log: the number of leaves and the compact
     * range of the tree they form.
     *
     * @return array{size: int, frontier: list<string>}
     */
    public function scan(string $host): array
    {
        $stmt = $this->pdo->prepare('SELECT log_scanned, log_frontier FROM federation_peers WHERE host = ?');
        $stmt->execute([$host]);
        $row = $stmt->fetch();
        if (!$row) {
            return ['size' => 0, 'frontier' => []];
        }
        $packed = (string) $row['log_frontier'];

        return ['size' => (int) $row['log_scanned'], 'frontier' => $packed === '' ? [] : str_split($packed, 32)];
    }

    /**
     * How many entries of the peer's log, among the first `scanned` leaves, name
     * $username, and the index of the last one. Read together, so the counts always
     * describe exactly `scanned` leaves.
     *
     * @return array{scanned: int, entries: int, last_index: int}
     */
    public function entriesAbout(string $host, string $username): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT p.log_scanned, u.entries, u.last_index FROM federation_peers p
             LEFT JOIN federation_remote_users u ON u.host = p.host AND u.username = ?
             WHERE p.host = ?',
        );
        $stmt->execute([$username, $host]);
        $row = $stmt->fetch();
        if (!$row) {
            return ['scanned' => 0, 'entries' => 0, 'last_index' => -1];
        }

        return [
            'scanned' => (int) $row['log_scanned'],
            'entries' => $row['entries'] === null ? 0 : (int) $row['entries'],
            'last_index' => $row['last_index'] === null ? -1 : (int) $row['last_index'],
        ];
    }

    /**
     * Record that leaves [$from, $to) were read and verified, together with how many of
     * them name each user. Nothing is stored if another reader got there first, so the
     * counts are never added twice. Returns whether this call stored the progress.
     *
     * @param list<string> $frontier
     * @param array<string, array{entries: int, last_index: int}> $users
     */
    public function recordScan(string $host, int $from, int $to, array $frontier, array $users): bool
    {
        $this->pdo->beginTransaction();
        try {
            $stmt = $this->pdo->prepare('UPDATE federation_peers SET log_scanned = ?, log_frontier = ? WHERE host = ? AND log_scanned = ?');
            $stmt->execute([$to, implode('', $frontier), $host, $from]);
            if ($stmt->rowCount() !== 1) {
                $this->pdo->rollBack();

                return false;
            }
            $add = $this->pdo->prepare(
                'INSERT INTO federation_remote_users (host, username, entries, last_index) VALUES (?, ?, ?, ?)
                 ON DUPLICATE KEY UPDATE entries = entries + VALUES(entries), last_index = VALUES(last_index)',
            );
            foreach ($users as $username => $seen) {
                $add->execute([$host, (string) $username, $seen['entries'], $seen['last_index']]);
            }
            $this->pdo->commit();

            return true;
        } catch (\Throwable $e) {
            $this->pdo->rollBack();
            throw $e;
        }
    }
}
