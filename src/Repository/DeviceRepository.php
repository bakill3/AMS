<?php

declare(strict_types=1);

namespace Deost\Ams\Repository;

use PDO;

/**
 * Devices and their MLS key packages.
 *
 * A device is one installation of a client (a browser profile, a phone). It has
 * its own MLS signature key, generated inside ams-core, bound to the account by a
 * signature from the account's identity key. Key packages are single-use: each one
 * is handed out once, to whoever adds this device to a group.
 */
final class DeviceRepository
{
    /** @param int $ttlDays how long an unclaimed key package stays claimable */
    public function __construct(private readonly PDO $pdo, private readonly int $ttlDays = 30)
    {
    }

    /** @return int the device row id */
    public function register(int $userId, string $deviceId, string $label, string $mlsSignaturePublic, string $registrationSignature): int
    {
        $this->pdo->prepare(
            'INSERT INTO devices (user_id, device_id, label, mls_signature_public, registration_signature) VALUES (?, ?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE label = VALUES(label), last_seen_at = NOW(3)'
        )->execute([$userId, $deviceId, $label, $mlsSignaturePublic, $registrationSignature]);

        return $this->find($userId, $deviceId)['id'] ?? throw new \RuntimeException('Device vanished after insert.');
    }

    /** @return array<string, mixed>|null */
    public function find(int $userId, string $deviceId): ?array
    {
        $stmt = $this->pdo->prepare('SELECT * FROM devices WHERE user_id = ? AND device_id = ? AND revoked_at IS NULL');
        $stmt->execute([$userId, $deviceId]);
        $row = $stmt->fetch();

        return $row ? self::present($row) : null;
    }

    /**
     * A device by the id the client chose, whoever owns it. Revoked devices are not found.
     *
     * @return array<string, mixed>|null
     */
    public function findByDeviceId(string $deviceId): ?array
    {
        $stmt = $this->pdo->prepare('SELECT * FROM devices WHERE device_id = ? AND revoked_at IS NULL');
        $stmt->execute([$deviceId]);
        $row = $stmt->fetch();

        return $row ? self::present($row) : null;
    }

    /** The row id of a user's device, revoked or not. */
    public function rowIdOf(int $userId, string $deviceId): ?int
    {
        $stmt = $this->pdo->prepare('SELECT id FROM devices WHERE user_id = ? AND device_id = ?');
        $stmt->execute([$userId, $deviceId]);
        $id = $stmt->fetchColumn();

        return $id === false ? null : (int) $id;
    }

    public function isRevoked(int $userId, string $deviceId): bool
    {
        $stmt = $this->pdo->prepare('SELECT 1 FROM devices WHERE user_id = ? AND device_id = ? AND revoked_at IS NOT NULL');
        $stmt->execute([$userId, $deviceId]);

        return (bool) $stmt->fetchColumn();
    }

    /** @return array<string, mixed>|null */
    public function findById(int $id): ?array
    {
        $stmt = $this->pdo->prepare('SELECT * FROM devices WHERE id = ? AND revoked_at IS NULL');
        $stmt->execute([$id]);
        $row = $stmt->fetch();

        return $row ? self::present($row) : null;
    }

    /**
     * Active devices of the given users, with how many unclaimed key packages each has.
     *
     * @param list<int> $userIds
     * @return list<array<string, mixed>>
     */
    public function forUsers(array $userIds): array
    {
        if ($userIds === []) {
            return [];
        }
        $marks = implode(',', array_fill(0, count($userIds), '?'));
        $stmt = $this->pdo->prepare(
            "SELECT d.*, (SELECT COUNT(*) FROM key_packages k WHERE k.device_id = d.id AND k.claimed_at IS NULL AND k.created_at > NOW(3) - INTERVAL ? DAY) AS packages
             FROM devices d WHERE d.user_id IN ($marks) AND d.revoked_at IS NULL ORDER BY d.user_id, d.id"
        );
        $stmt->execute([$this->ttlDays, ...array_values($userIds)]);

        return array_values(array_map(self::present(...), $stmt->fetchAll()));
    }

    public function revoke(int $userId, string $deviceId): bool
    {
        $stmt = $this->pdo->prepare('UPDATE devices SET revoked_at = NOW(3) WHERE user_id = ? AND device_id = ? AND revoked_at IS NULL');
        $stmt->execute([$userId, $deviceId]);

        return $stmt->rowCount() === 1;
    }

    public function storeSync(int $toDevice, int $fromDevice, int $conversationId, string $blob): void
    {
        $this->pdo->prepare('INSERT INTO device_sync (to_device, from_device, conversation_id, payload) VALUES (?, ?, ?, ?)')
            ->execute([$toDevice, $fromDevice, $conversationId, $blob]);
    }

    /**
     * Hand over and delete every sync blob addressed to a device.
     *
     * @return list<array{id: int, from_device: int, conversation_id: int, blob: string}>
     */
    public function takeSync(int $toDevice): array
    {
        $stmt = $this->pdo->prepare('SELECT id, from_device, conversation_id, payload FROM device_sync WHERE to_device = ? ORDER BY id');
        $stmt->execute([$toDevice]);
        $rows = array_values(array_map(static fn (array $r) => [
            'id' => (int) $r['id'],
            'from_device' => (int) $r['from_device'],
            'conversation_id' => (int) $r['conversation_id'],
            'blob' => base64_encode($r['payload']),
        ], $stmt->fetchAll()));
        if ($rows !== []) {
            $marks = implode(',', array_fill(0, count($rows), '?'));
            $this->pdo->prepare("DELETE FROM device_sync WHERE id IN ($marks)")->execute(array_column($rows, 'id'));
        }

        return $rows;
    }

    public function touch(int $id): void
    {
        $this->pdo->prepare('UPDATE devices SET last_seen_at = NOW(3) WHERE id = ?')->execute([$id]);
    }

    /** @param list<string> $packages raw MlsMessage(KeyPackage) bytes */
    public function addKeyPackages(int $deviceId, array $packages): void
    {
        $stmt = $this->pdo->prepare('INSERT INTO key_packages (device_id, key_package) VALUES (?, ?)');
        foreach ($packages as $package) {
            $stmt->execute([$deviceId, $package]);
        }
    }

    /** Drop packages nobody has claimed, e.g. after the client moved to another ciphersuite. */
    public function discardUnclaimed(int $deviceId): void
    {
        $this->pdo->prepare('DELETE FROM key_packages WHERE device_id = ? AND claimed_at IS NULL')->execute([$deviceId]);
    }

    /**
     * Drop unclaimed packages older than the TTL. A package that sat on the server for
     * weeks is one whose private key has sat in a browser's storage just as long; the
     * device publishes fresh ones instead.
     */
    public function discardExpired(int $deviceId): int
    {
        $stmt = $this->pdo->prepare('DELETE FROM key_packages WHERE device_id = ? AND claimed_at IS NULL AND created_at <= NOW(3) - INTERVAL ? DAY');
        $stmt->execute([$deviceId, $this->ttlDays]);

        return $stmt->rowCount();
    }

    /** Unclaimed packages still young enough to hand out. */
    public function unclaimedCount(int $deviceId): int
    {
        $stmt = $this->pdo->prepare('SELECT COUNT(*) FROM key_packages WHERE device_id = ? AND claimed_at IS NULL AND created_at > NOW(3) - INTERVAL ? DAY');
        $stmt->execute([$deviceId, $this->ttlDays]);

        return (int) $stmt->fetchColumn();
    }

    /**
     * Take one unclaimed key package per device, atomically, so two people adding
     * the same device at once never get the same package.
     *
     * @param list<int> $deviceIds
     * @return array<int, string> device id => raw key package
     */
    public function claimKeyPackages(array $deviceIds, ?int $claimerId): array
    {
        $out = [];
        $this->pdo->beginTransaction();
        try {
            $pick = $this->pdo->prepare('SELECT id, key_package FROM key_packages WHERE device_id = ? AND claimed_at IS NULL AND created_at > NOW(3) - INTERVAL ? DAY ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED');
            $claim = $this->pdo->prepare('UPDATE key_packages SET claimed_by = ?, claimed_at = NOW(3) WHERE id = ?');
            foreach ($deviceIds as $deviceId) {
                $pick->execute([$deviceId, $this->ttlDays]);
                $row = $pick->fetch();
                if (!$row) {
                    continue;
                }
                $claim->execute([$claimerId, $row['id']]);
                $out[$deviceId] = $row['key_package'];
            }
            $this->pdo->commit();
        } catch (\Throwable $e) {
            $this->pdo->rollBack();
            throw $e;
        }

        return $out;
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private static function present(array $row): array
    {
        return [
            'id' => (int) $row['id'],
            'user_id' => (int) $row['user_id'],
            'device_id' => $row['device_id'],
            'label' => $row['label'],
            'mls_signature_public' => base64_encode($row['mls_signature_public']),
            'registration_signature' => base64_encode($row['registration_signature']),
            'packages' => isset($row['packages']) ? (int) $row['packages'] : null,
            'created_at' => $row['created_at'],
            'last_seen_at' => $row['last_seen_at'],
        ];
    }
}
