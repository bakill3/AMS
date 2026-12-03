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

    /** @return array{host: string, log_public_key: non-empty-string, tree_size: int, root_hash: ?string}|null */
    public function find(string $host): ?array
    {
        $stmt = $this->pdo->prepare('SELECT host, log_public_key, tree_size, root_hash FROM federation_peers WHERE host = ?');
        $stmt->execute([$host]);
        $row = $stmt->fetch();
        if (!$row || !is_string($row['log_public_key']) || $row['log_public_key'] === '') {
            return null;
        }

        return ['host' => (string) $row['host'], 'log_public_key' => $row['log_public_key'], 'tree_size' => (int) $row['tree_size'], 'root_hash' => $row['root_hash'] === null ? null : (string) $row['root_hash']];
    }

    public function pin(string $host, string $logPublicKey): void
    {
        $this->pdo->prepare('INSERT INTO federation_peers (host, log_public_key) VALUES (?, ?) ON DUPLICATE KEY UPDATE last_seen_at = NOW(3)')
            ->execute([$host, $logPublicKey]);
    }

    public function advance(string $host, int $treeSize, string $rootHash): void
    {
        $this->pdo->prepare('UPDATE federation_peers SET tree_size = ?, root_hash = ?, last_seen_at = NOW(3) WHERE host = ? AND tree_size <= ?')
            ->execute([$treeSize, $rootHash, $host, $treeSize]);
    }
}
