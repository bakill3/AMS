<?php

declare(strict_types=1);

namespace Deost\Ams\Repository;

use PDO;

final class PasskeyRepository
{
    public function __construct(private readonly PDO $pdo)
    {
    }

    public function create(int $userId, string $credentialId, string $publicKeyPem, int $signCount, string $label, ?string $wrappedIdentity): int
    {
        $this->pdo->prepare(
            'INSERT INTO passkeys (user_id, credential_id, public_key, sign_count, label, wrapped_identity) VALUES (?, ?, ?, ?, ?, ?)'
        )->execute([$userId, $credentialId, $publicKeyPem, $signCount, $label, $wrappedIdentity]);

        return (int) $this->pdo->lastInsertId();
    }

    /** @return array<string, mixed>|null */
    public function findByCredential(string $credentialId): ?array
    {
        $stmt = $this->pdo->prepare('SELECT * FROM passkeys WHERE credential_id = ?');
        $stmt->execute([$credentialId]);
        $row = $stmt->fetch();

        return $row === false ? null : $row;
    }

    /** @return list<array{id: int, label: string, unlocks: bool, created_at: string, last_used_at: string|null}> */
    public function forUser(int $userId): array
    {
        $stmt = $this->pdo->prepare('SELECT id, label, wrapped_identity IS NOT NULL AS unlocks, created_at, last_used_at FROM passkeys WHERE user_id = ? ORDER BY id');
        $stmt->execute([$userId]);

        return array_values(array_map(static fn (array $r) => [
            'id' => (int) $r['id'],
            'label' => (string) $r['label'],
            'unlocks' => (bool) $r['unlocks'],
            'created_at' => (string) $r['created_at'],
            'last_used_at' => $r['last_used_at'] === null ? null : (string) $r['last_used_at'],
        ], $stmt->fetchAll()));
    }

    /** @return list<string> raw credential IDs */
    public function credentialIds(int $userId): array
    {
        $stmt = $this->pdo->prepare('SELECT credential_id FROM passkeys WHERE user_id = ?');
        $stmt->execute([$userId]);

        return array_values(array_map('strval', $stmt->fetchAll(PDO::FETCH_COLUMN)));
    }

    public function touch(int $id, int $signCount): void
    {
        $this->pdo->prepare('UPDATE passkeys SET sign_count = ?, last_used_at = CURRENT_TIMESTAMP(3) WHERE id = ?')->execute([$signCount, $id]);
    }

    public function delete(int $id, int $userId): bool
    {
        $stmt = $this->pdo->prepare('DELETE FROM passkeys WHERE id = ? AND user_id = ?');
        $stmt->execute([$id, $userId]);

        return $stmt->rowCount() > 0;
    }
}
