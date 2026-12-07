<?php

declare(strict_types=1);

namespace Deost\Ams\Repository;

use PDO;
use PDOException;

final class ConversationRepository
{
    public function __construct(private readonly PDO $pdo)
    {
    }

    public static function directKey(int $a, int $b): string
    {
        return min($a, $b) . ':' . max($a, $b);
    }

    public function findDirectId(int $a, int $b): ?int
    {
        $stmt = $this->pdo->prepare('SELECT id FROM conversations WHERE direct_key = ?');
        $stmt->execute([self::directKey($a, $b)]);
        $id = $stmt->fetchColumn();

        return $id === false ? null : (int) $id;
    }

    /**
     * Create a conversation with its first key epoch, atomically.
     *
     * @param list<int>          $memberIds  including the creator
     * @param array<int, string> $sealedKeys user id => sealed epoch-1 key
     * @param array{source: string, serial: int|null, index: int|null} $entropy
     */
    public function create(string $kind, ?string $title, int $creatorId, array $memberIds, array $sealedKeys, array $entropy): int
    {
        $directKey = $kind === 'direct' ? self::directKey($memberIds[0], $memberIds[1]) : null;

        $this->pdo->beginTransaction();
        try {
            $this->pdo->prepare('INSERT INTO conversations (kind, title, direct_key, created_by) VALUES (?, ?, ?, ?)')
                ->execute([$kind, $title, $directKey, $creatorId]);
            $id = (int) $this->pdo->lastInsertId();

            $this->insertEpoch($id, 1, $creatorId, $entropy, $sealedKeys);
            $member = $this->pdo->prepare('INSERT INTO conversation_members (conversation_id, user_id, role, joined_epoch) VALUES (?, ?, ?, 1)');
            foreach ($memberIds as $userId) {
                $member->execute([$id, $userId, $userId === $creatorId ? 'owner' : 'member']);
            }

            $this->pdo->commit();

            return $id;
        } catch (PDOException $e) {
            $this->pdo->rollBack();
            if ($directKey !== null && (int) ($e->errorInfo[1] ?? 0) === 1062 && ($existing = $this->findDirectId($memberIds[0], $memberIds[1])) !== null) {
                return $existing;
            }
            throw $e;
        }
    }

    /**
     * Start a new key epoch, optionally adding members, atomically.
     *
     * @param array<int, string> $sealedKeys user id => sealed key, for every member of the new epoch
     * @param list<int>          $newMemberIds
     * @param array{source: string, serial: int|null, index: int|null} $entropy
     */
    public function rotate(int $conversationId, int $expectedEpoch, int $actorId, array $sealedKeys, array $newMemberIds, array $entropy): int
    {
        $this->pdo->beginTransaction();
        try {
            $stmt = $this->pdo->prepare('SELECT current_epoch FROM conversations WHERE id = ? FOR UPDATE');
            $stmt->execute([$conversationId]);
            if ((int) $stmt->fetchColumn() !== $expectedEpoch) {
                $this->pdo->rollBack();
                throw new \DomainException('The conversation key changed meanwhile. Reload and try again.');
            }

            $epoch = $expectedEpoch + 1;
            $this->insertEpoch($conversationId, $epoch, $actorId, $entropy, $sealedKeys);

            $member = $this->pdo->prepare('INSERT INTO conversation_members (conversation_id, user_id, role, joined_epoch) VALUES (?, ?, \'member\', ?)');
            foreach ($newMemberIds as $userId) {
                $member->execute([$conversationId, $userId, $epoch]);
            }

            $this->pdo->prepare('UPDATE conversations SET current_epoch = ?, rotation_required = 0 WHERE id = ?')->execute([$epoch, $conversationId]);
            $this->pdo->commit();

            return $epoch;
        } catch (\Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            throw $e;
        }
    }

    public function removeMember(int $conversationId, int $userId): void
    {
        $this->pdo->beginTransaction();
        $this->pdo->prepare('DELETE FROM conversation_members WHERE conversation_id = ? AND user_id = ?')->execute([$conversationId, $userId]);
        // Whoever speaks next must first rotate to a key the departed member never had.
        $this->pdo->prepare('UPDATE conversations SET rotation_required = 1 WHERE id = ?')->execute([$conversationId]);
        $this->pdo->commit();
    }

    /** @return array<string, mixed>|null */
    public function find(int $id): ?array
    {
        $stmt = $this->pdo->prepare('SELECT * FROM conversations WHERE id = ?');
        $stmt->execute([$id]);
        $row = $stmt->fetch();

        return $row === false ? null : $row;
    }

    public function isMember(int $conversationId, int $userId): bool
    {
        $stmt = $this->pdo->prepare('SELECT 1 FROM conversation_members WHERE conversation_id = ? AND user_id = ?');
        $stmt->execute([$conversationId, $userId]);

        return $stmt->fetchColumn() !== false;
    }

    /** @return list<int> */
    public function memberIds(int $conversationId): array
    {
        $stmt = $this->pdo->prepare('SELECT user_id FROM conversation_members WHERE conversation_id = ?');
        $stmt->execute([$conversationId]);

        return array_values(array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN)));
    }

    /**
     * Members with their public keys and read markers.
     *
     * @return list<array<string, mixed>>
     */
    public function members(int $conversationId): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT u.id, u.username, u.display_name, u.box_public, u.sign_public, m.role, m.joined_epoch, m.last_read_message_id
             FROM conversation_members m JOIN users u ON u.id = m.user_id
             WHERE m.conversation_id = ? ORDER BY m.joined_at, u.id'
        );
        $stmt->execute([$conversationId]);

        return array_values(array_map(static fn (array $r) => [
            'id' => (int) $r['id'],
            'username' => $r['username'],
            'display_name' => $r['display_name'],
            'box_public' => base64_encode($r['box_public']),
            'sign_public' => base64_encode($r['sign_public']),
            'role' => $r['role'],
            'joined_epoch' => (int) $r['joined_epoch'],
            'last_read' => (int) $r['last_read_message_id'],
        ], $stmt->fetchAll()));
    }

    /** @return list<int> everyone the user shares a conversation with */
    public function peerIds(int $userId): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT DISTINCT other.user_id FROM conversation_members me
             JOIN conversation_members other ON other.conversation_id = me.conversation_id AND other.user_id <> me.user_id
             WHERE me.user_id = ?'
        );
        $stmt->execute([$userId]);

        return array_values(array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN)));
    }

    /**
     * The epoch keys sealed to this user, with each epoch's entropy provenance.
     *
     * @return list<array<string, mixed>>
     */
    public function keysFor(int $conversationId, int $userId): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT k.epoch, k.sealed_key, e.key_source, e.entropy_serial, e.entropy_index, e.created_by, e.created_at
             FROM conversation_keys k JOIN conversation_epochs e ON e.conversation_id = k.conversation_id AND e.epoch = k.epoch
             WHERE k.conversation_id = ? AND k.user_id = ? ORDER BY k.epoch'
        );
        $stmt->execute([$conversationId, $userId]);

        return array_values(array_map(static fn (array $r) => [
            'epoch' => (int) $r['epoch'],
            'sealed_key' => base64_encode($r['sealed_key']),
            'source' => $r['key_source'],
            'entropy_serial' => $r['entropy_serial'] === null ? null : (int) $r['entropy_serial'],
            'entropy_index' => $r['entropy_index'] === null ? null : (int) $r['entropy_index'],
            'created_by' => (int) $r['created_by'],
            'created_at' => $r['created_at'],
        ], $stmt->fetchAll()));
    }

    /**
     * Inbox: conversations with the latest (still encrypted) message and unread counts.
     *
     * @return list<array<string, mixed>>
     */
    public function inbox(int $userId, ?int $onlyConversationId = null): array
    {
        $sql = 'SELECT c.id, c.kind, c.protocol, c.v3_epochs, c.title, c.created_by, c.origin_host, c.origin_id, c.conversation_uid, c.community_id, c.broadcast, c.current_epoch, c.rotation_required, c.created_at,
                       me.last_read_message_id AS my_last_read, me.joined_epoch AS my_joined_epoch,
                       (SELECT key_source FROM conversation_epochs WHERE conversation_id = c.id AND key_source LIKE ' . "'mls:%'" . ' ORDER BY epoch DESC LIMIT 1) AS mls_source,
                       (SELECT epoch FROM conversation_epochs WHERE conversation_id = c.id AND key_source LIKE ' . "'mls:%'" . ' ORDER BY epoch DESC LIMIT 1) AS mls_since,
                       EXISTS (SELECT 1 FROM conversation_delivery_keys WHERE conversation_id = c.id AND epoch = c.current_epoch) AS sealed,
                       m.id AS last_id, m.epoch AS last_epoch, m.sender_id AS last_sender_id, m.device_id AS last_device_id, m.sender_address AS last_sender_address, m.version AS last_version, m.counter AS last_counter, m.kind AS last_kind, m.nonce AS last_nonce,
                       m.ciphertext AS last_ciphertext, m.signature AS last_signature, m.sealed_tag AS last_sealed_tag, m.created_at AS last_created_at,
                       (SELECT COUNT(*) FROM messages mx
                         WHERE mx.conversation_id = c.id AND mx.id > me.last_read_message_id AND (mx.sender_id IS NULL OR mx.sender_id <> me.user_id)) AS unread
                FROM conversation_members me
                JOIN conversations c ON c.id = me.conversation_id
                LEFT JOIN messages m ON m.id = (SELECT MAX(id) FROM messages WHERE conversation_id = c.id)
                WHERE me.user_id = ?' . ($onlyConversationId !== null ? ' AND c.id = ?' : '') . '
                ORDER BY COALESCE(m.created_at, c.created_at) DESC';

        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($onlyConversationId !== null ? [$userId, $onlyConversationId] : [$userId]);

        return array_values($stmt->fetchAll());
    }

    /** Advance a member's read marker (never moves backwards). */
    public function markRead(int $conversationId, int $userId, int $messageId): bool
    {
        $stmt = $this->pdo->prepare(
            'UPDATE conversation_members SET last_read_message_id = ?
             WHERE conversation_id = ? AND user_id = ? AND last_read_message_id < ?'
        );
        $stmt->execute([$messageId, $conversationId, $userId, $messageId]);

        return $stmt->rowCount() > 0;
    }

    /**
     * @param array{source: string, serial: int|null, index: int|null} $entropy
     * @param array<int, string> $sealedKeys
     */
    /**
     * An MLS conversation has members and an epoch counter but no server-side
     * key epochs; the group state lives in each member's ams-core.
     *
     * @param list<int> $memberIds including the creator
     */
    public function createMls(string $kind, ?string $title, int $creatorId, array $memberIds, string $groupId, ?string $originHost = null, ?int $originId = null, int $epoch = 1, ?string $conversationUid = null): int
    {
        // Two local people share one direct conversation. One that crosses servers is
        // keyed by its origin instead, so no direct key.
        $directKey = $kind === 'direct' && $originHost === null && count($memberIds) === 2 ? self::directKey($memberIds[0], $memberIds[1]) : null;

        $own = $this->begin();
        try {
            $this->pdo->prepare('INSERT INTO conversations (kind, protocol, title, direct_key, created_by, origin_host, origin_id, conversation_uid, current_epoch) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
                ->execute([$kind, 'mls', $title, $directKey, $creatorId, $originHost, $originId, $conversationUid, $epoch]);
            $id = (int) $this->pdo->lastInsertId();
            $this->pdo->prepare('INSERT INTO conversation_epochs (conversation_id, epoch, key_source, created_by) VALUES (?, ?, ?, ?)')
                ->execute([$id, $epoch, 'mls:' . $groupId, $creatorId]);

            $member = $this->pdo->prepare('INSERT INTO conversation_members (conversation_id, user_id, role, joined_epoch) VALUES (?, ?, ?, ?)');
            foreach ($memberIds as $userId) {
                $member->execute([$id, $userId, $userId === $creatorId && $originHost === null ? 'owner' : 'member', $epoch]);
            }
            if ($own) {
                $this->pdo->commit();
            }

            return $id;
        } catch (PDOException $e) {
            if ($own) {
                $this->pdo->rollBack();
            }
            if ($directKey !== null && (int) ($e->errorInfo[1] ?? 0) === 1062 && ($existing = $this->findDirectId($memberIds[0], $memberIds[1])) !== null) {
                return $existing;
            }
            throw $e;
        }
    }

    /**
     * The candidate delivery keys registered for this epoch, oldest first; empty while
     * nobody has registered one.
     *
     * @return list<string>
     */
    public function deliveryKeys(int $conversationId, int $epoch): array
    {
        $stmt = $this->pdo->prepare('SELECT delivery_key FROM conversation_delivery_keys WHERE conversation_id = ? AND epoch = ?');
        $stmt->execute([$conversationId, $epoch]);

        return array_values(array_filter($stmt->fetchAll(PDO::FETCH_COLUMN), 'is_string'));
    }

    /**
     * Sealed posts are accepted for the current epoch only, so once the group moves on
     * the earlier epochs' delivery keys are deleted: a member the commit removed can no
     * longer make a tag that verifies, nor spend the group's sealed-post limit. A key a
     * mirror learns late for a past epoch is never consulted and goes at the next advance.
     */
    private function dropPastDeliveryKeys(int $conversationId, int $epoch): void
    {
        $this->pdo->prepare('DELETE FROM conversation_delivery_keys WHERE conversation_id = ? AND epoch < ?')->execute([$conversationId, $epoch]);
    }

    /**
     * Add a candidate delivery key for an epoch. True if the epoch now holds the key
     * (it may have already), false if it holds `$max` other keys or does not exist.
     */
    public function addDeliveryKey(int $conversationId, int $epoch, string $key, int $max): bool
    {
        return $this->transaction(function () use ($conversationId, $epoch, $key, $max): bool {
            // Lock the epoch so two registrations cannot both see room for one more.
            $lock = $this->pdo->prepare('SELECT 1 FROM conversation_epochs WHERE conversation_id = ? AND epoch = ? FOR UPDATE');
            $lock->execute([$conversationId, $epoch]);
            if ($lock->fetchColumn() === false) {
                return false;
            }
            $keys = $this->deliveryKeys($conversationId, $epoch);
            if (in_array($key, $keys, true)) {
                return true;
            }
            if (count($keys) >= $max) {
                return false;
            }
            $this->pdo->prepare('INSERT INTO conversation_delivery_keys (conversation_id, epoch, delivery_key) VALUES (?, ?, ?)')
                ->execute([$conversationId, $epoch, $key]);

            return true;
        });
    }

    /**
     * Apply a commit: epoch N -> N+1, with membership changes. Serialised by a row
     * lock so concurrent commits for the same epoch cannot both win.
     *
     * @param list<int> $addIds
     * @param list<int> $removeIds
     */
    public function advanceMlsEpoch(int $conversationId, int $expectedEpoch, array $addIds, array $removeIds): int
    {
        $own = $this->begin();
        try {
            $stmt = $this->pdo->prepare('SELECT current_epoch FROM conversations WHERE id = ? FOR UPDATE');
            $stmt->execute([$conversationId]);
            if ((int) $stmt->fetchColumn() !== $expectedEpoch) {
                if ($own) {
                    $this->pdo->rollBack();
                }
                throw new \DomainException('The group moved to a new epoch meanwhile. Process it and try again.');
            }
            $epoch = $expectedEpoch + 1;
            $this->pdo->prepare('UPDATE conversations SET current_epoch = ? WHERE id = ?')->execute([$epoch, $conversationId]);
            $this->dropPastDeliveryKeys($conversationId, $epoch);
            $this->pdo->prepare('INSERT INTO conversation_epochs (conversation_id, epoch, key_source, created_by) VALUES (?, ?, ?, ?)')
                ->execute([$conversationId, $epoch, 'mls', 0]);

            $add = $this->pdo->prepare('INSERT IGNORE INTO conversation_members (conversation_id, user_id, role, joined_epoch) VALUES (?, ?, ?, ?)');
            foreach ($addIds as $userId) {
                $add->execute([$conversationId, $userId, 'member', $epoch]);
            }
            if ($removeIds !== []) {
                $marks = implode(',', array_fill(0, count($removeIds), '?'));
                $this->pdo->prepare("DELETE FROM conversation_members WHERE conversation_id = ? AND user_id IN ($marks)")->execute([$conversationId, ...$removeIds]);
            }
            if ($own) {
                $this->pdo->commit();
            }

            return $epoch;
        } catch (PDOException $e) {
            if ($own) {
                $this->pdo->rollBack();
            }
            throw $e;
        }
    }

    /** Start a transaction unless the caller already holds one. Returns whether we own it. */
    public function begin(): bool
    {
        if ($this->pdo->inTransaction()) {
            return false;
        }
        $this->pdo->beginTransaction();

        return true;
    }

    /**
     * Run $fn inside one transaction, joining the caller's if there is one. The MLS
     * service uses it so an epoch advance, its welcomes and its commit row land together.
     *
     * @template T
     * @param callable(): T $fn
     * @return T
     */
    /**
     * Turn a v3 conversation into an MLS one. The v3 epochs stay as they are (members keep
     * their sealed keys for the history); the next epoch is the group's first.
     * Returns the new epoch.
     *
     * @throws \DomainException when the conversation is not v3 or the epoch moved
     */
    public function convertToMls(int $conversationId, int $expectedEpoch, string $groupId, int $actorId): int
    {
        $own = $this->begin();
        try {
            $stmt = $this->pdo->prepare('SELECT protocol, current_epoch FROM conversations WHERE id = ? FOR UPDATE');
            $stmt->execute([$conversationId]);
            $row = $stmt->fetch();
            if ($row === false || $row['protocol'] !== 'v3') {
                throw new \DomainException('This conversation already runs on MLS.');
            }
            if ((int) $row['current_epoch'] !== $expectedEpoch) {
                throw new \DomainException('The conversation moved to another epoch; reload and try again.');
            }
            $epoch = $expectedEpoch + 1;
            $this->pdo->prepare('UPDATE conversations SET protocol = ?, v3_epochs = ?, current_epoch = ?, rotation_required = 0 WHERE id = ?')
                ->execute(['mls', $expectedEpoch, $epoch, $conversationId]);
            $this->pdo->prepare('INSERT INTO conversation_epochs (conversation_id, epoch, key_source, created_by) VALUES (?, ?, ?, ?)')
                ->execute([$conversationId, $epoch, 'mls:' . $groupId, $actorId]);
            if ($own) {
                $this->pdo->commit();
            }

            return $epoch;
        } catch (\Throwable $e) {
            if ($own) {
                $this->pdo->rollBack();
            }
            throw $e;
        }
    }

    /**
     * Move an MLS conversation onto a fresh group (a new ciphersuite, typically). The
     * next epoch names the new group; earlier epochs keep the old one.
     *
     * @throws \DomainException when the conversation is not MLS or the epoch moved
     */
    public function rekeyMls(int $conversationId, int $expectedEpoch, string $groupId, int $actorId): int
    {
        $own = $this->begin();
        try {
            $stmt = $this->pdo->prepare('SELECT protocol, current_epoch FROM conversations WHERE id = ? FOR UPDATE');
            $stmt->execute([$conversationId]);
            $row = $stmt->fetch();
            if ($row === false || $row['protocol'] !== 'mls') {
                throw new \DomainException('This conversation does not run on MLS.');
            }
            if ((int) $row['current_epoch'] !== $expectedEpoch) {
                throw new \DomainException('The group moved to a new epoch meanwhile. Process it and try again.');
            }
            $epoch = $expectedEpoch + 1;
            $this->pdo->prepare('UPDATE conversations SET current_epoch = ? WHERE id = ?')->execute([$epoch, $conversationId]);
            $this->dropPastDeliveryKeys($conversationId, $epoch);
            $this->pdo->prepare('INSERT INTO conversation_epochs (conversation_id, epoch, key_source, created_by) VALUES (?, ?, ?, ?)')
                ->execute([$conversationId, $epoch, 'mls:' . $groupId, $actorId]);
            if ($own) {
                $this->pdo->commit();
            }

            return $epoch;
        } catch (\Throwable $e) {
            if ($own) {
                $this->pdo->rollBack();
            }
            throw $e;
        }
    }

    public function transaction(callable $fn): mixed
    {
        $own = $this->begin();
        try {
            $out = $fn();
            if ($own) {
                $this->pdo->commit();
            }

            return $out;
        } catch (\Throwable $e) {
            if ($own && $this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            throw $e;
        }
    }

    /* ---- Device ledger for MLS groups ----------------------------------------- */

    /** @param list<int> $deviceRowIds */
    public function addDevices(int $conversationId, array $deviceRowIds, int $epoch): void
    {
        $stmt = $this->pdo->prepare(
            'INSERT INTO conversation_devices (conversation_id, device_id, joined_epoch, removed_epoch) VALUES (?, ?, ?, NULL)
             ON DUPLICATE KEY UPDATE joined_epoch = VALUES(joined_epoch), removed_epoch = NULL'
        );
        foreach ($deviceRowIds as $id) {
            $stmt->execute([$conversationId, $id, $epoch]);
        }
    }

    /** @param list<int> $deviceRowIds */
    public function removeDevices(int $conversationId, array $deviceRowIds, int $epoch): void
    {
        if ($deviceRowIds === []) {
            return;
        }
        $marks = implode(',', array_fill(0, count($deviceRowIds), '?'));
        $this->pdo->prepare("UPDATE conversation_devices SET removed_epoch = ? WHERE conversation_id = ? AND removed_epoch IS NULL AND device_id IN ($marks)")
            ->execute([$epoch, $conversationId, ...$deviceRowIds]);
    }

    /**
     * Devices still in the tree that should not be: revoked ones, and those of people
     * who are no longer members. A commit has to remove them before anyone sends.
     *
     * @return list<array{id: int, user_id: int, device_id: string, username: string, reason: string}>
     */
    public function staleDevices(int $conversationId): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT d.id, d.user_id, d.device_id, u.username, d.revoked_at, m.user_id AS member
             FROM conversation_devices cd
             JOIN devices d ON d.id = cd.device_id
             JOIN users u ON u.id = d.user_id
             LEFT JOIN conversation_members m ON m.conversation_id = cd.conversation_id AND m.user_id = d.user_id
             WHERE cd.conversation_id = ? AND cd.removed_epoch IS NULL AND (d.revoked_at IS NOT NULL OR m.user_id IS NULL)
             ORDER BY d.id'
        );
        $stmt->execute([$conversationId]);

        return array_values(array_map(static fn (array $r) => [
            'id' => (int) $r['id'],
            'user_id' => (int) $r['user_id'],
            'device_id' => (string) $r['device_id'],
            'username' => (string) $r['username'],
            'reason' => $r['revoked_at'] !== null ? 'revoked' : 'left',
        ], $stmt->fetchAll()));
    }

    /**
     * Every device still in the tree, with its owner.
     *
     * @return list<array{id: int, user_id: int, device_id: string}>
     */
    public function devicesIn(int $conversationId): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT d.id, d.user_id, d.device_id FROM conversation_devices cd JOIN devices d ON d.id = cd.device_id
             WHERE cd.conversation_id = ? AND cd.removed_epoch IS NULL ORDER BY d.id'
        );
        $stmt->execute([$conversationId]);

        return array_values(array_map(static fn (array $r) => ['id' => (int) $r['id'], 'user_id' => (int) $r['user_id'], 'device_id' => (string) $r['device_id']], $stmt->fetchAll()));
    }

    /**
     * Every local device that has been in the tree, with the epochs it was there for
     * (from joined_epoch up to, not including, removed_epoch) and what its owner signed
     * when registering it. Clients check each leaf a commit adds against this and the
     * transparency log before merging; see public/assets/admission.js.
     *
     * @return list<array{user_id: int, device_id: string, mls_signature_public: string, registration_signature: string, joined_epoch: int, removed_epoch: ?int}>
     */
    public function deviceLedger(int $conversationId): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT d.user_id, d.device_id, d.mls_signature_public, d.registration_signature, cd.joined_epoch, cd.removed_epoch
             FROM conversation_devices cd JOIN devices d ON d.id = cd.device_id
             WHERE cd.conversation_id = ? ORDER BY d.id'
        );
        $stmt->execute([$conversationId]);

        return array_values(array_map(static fn (array $r) => [
            'user_id' => (int) $r['user_id'],
            'device_id' => (string) $r['device_id'],
            'mls_signature_public' => base64_encode((string) $r['mls_signature_public']),
            'registration_signature' => base64_encode((string) $r['registration_signature']),
            'joined_epoch' => (int) $r['joined_epoch'],
            'removed_epoch' => $r['removed_epoch'] === null ? null : (int) $r['removed_epoch'],
        ], $stmt->fetchAll()));
    }

    /** @return list<int> MLS conversation ids this device currently sits in */
    public function conversationsOfDevice(int $deviceRowId): array
    {
        $stmt = $this->pdo->prepare('SELECT conversation_id FROM conversation_devices WHERE device_id = ? AND removed_epoch IS NULL');
        $stmt->execute([$deviceRowId]);

        return array_values(array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN)));
    }

    public function setRotationRequired(int $conversationId, bool $required): void
    {
        $this->pdo->prepare('UPDATE conversations SET rotation_required = ? WHERE id = ?')->execute([$required ? 1 : 0, $conversationId]);
    }

    /** @param array<int, string> $welcomes device row id => raw welcome */
    public function storeWelcomes(int $conversationId, int $epoch, array $welcomes): void
    {
        $stmt = $this->pdo->prepare('REPLACE INTO mls_welcomes (conversation_id, device_id, epoch, welcome) VALUES (?, ?, ?, ?)');
        foreach ($welcomes as $deviceId => $welcome) {
            $stmt->execute([$conversationId, $deviceId, $epoch, $welcome]);
        }
    }

    /** @return list<array<string, mixed>> */
    public function welcomesFor(int $deviceId): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT w.conversation_id, w.epoch, w.welcome, c.kind, c.title, c.conversation_uid, c.origin_host FROM mls_welcomes w JOIN conversations c ON c.id = w.conversation_id
             WHERE w.device_id = ? ORDER BY w.created_at'
        );
        $stmt->execute([$deviceId]);

        return array_values(array_map(static fn (array $r) => [
            'conversation_id' => (int) $r['conversation_id'],
            'epoch' => (int) $r['epoch'],
            'kind' => $r['kind'],
            'title' => $r['title'],
            'conversation_uid' => $r['conversation_uid'],
            'origin_host' => $r['origin_host'],
            'welcome' => base64_encode($r['welcome']),
        ], $stmt->fetchAll()));
    }

    public function deleteWelcomesForDevice(int $deviceId): void
    {
        $this->pdo->prepare('DELETE FROM mls_welcomes WHERE device_id = ?')->execute([$deviceId]);
    }

    /** The mirror of a conversation another server hosts, if this server holds one. */
    /** The local conversation (not a mirror of another server's) with this uid, if any. */
    public function findByUid(string $conversationUid): ?int
    {
        $stmt = $this->pdo->prepare('SELECT id FROM conversations WHERE conversation_uid = ? AND origin_host IS NULL LIMIT 1');
        $stmt->execute([$conversationUid]);
        $id = $stmt->fetchColumn();

        return $id === false ? null : (int) $id;
    }

    /**
     * Give a conversation created before uids existed its uid (when it moves onto a new,
     * bound group). A uid once set never changes.
     *
     * @throws \DomainException when the conversation already has another uid
     */
    public function bindUid(int $conversationId, string $conversationUid): void
    {
        $stmt = $this->pdo->prepare('UPDATE conversations SET conversation_uid = ? WHERE id = ? AND conversation_uid IS NULL');
        $stmt->execute([$conversationUid, $conversationId]);
        if ($stmt->rowCount() === 0) {
            $check = $this->pdo->prepare('SELECT conversation_uid FROM conversations WHERE id = ?');
            $check->execute([$conversationId]);
            if ($check->fetchColumn() !== $conversationUid) {
                throw new \DomainException('This conversation already has another uid.');
            }
        }
    }

    public function findByOrigin(string $originHost, int $originId): ?int
    {
        $stmt = $this->pdo->prepare('SELECT id FROM conversations WHERE origin_host = ? AND origin_id = ?');
        $stmt->execute([$originHost, $originId]);
        $id = $stmt->fetchColumn();

        return $id === false ? null : (int) $id;
    }

    /**
     * Members who live on other servers, with the keys recorded for them.
     *
     * @return list<array{address: string, host: string, username: string, display_name: string, box_public: string, sign_public: string, joined_epoch: int, verified: bool, verify_error: ?string, verify_attempted_at: ?string}>
     */
    public function remoteMembers(int $conversationId): array
    {
        $stmt = $this->pdo->prepare('SELECT address, host, username, display_name, box_public, sign_public, joined_epoch, verified_at, verify_error, verify_attempted_at FROM conversation_remote_members WHERE conversation_id = ? ORDER BY created_at, address');
        $stmt->execute([$conversationId]);

        return array_values(array_map(static fn (array $r) => [
            'address' => (string) $r['address'],
            'host' => (string) $r['host'],
            'username' => (string) $r['username'],
            'display_name' => (string) $r['display_name'],
            'box_public' => base64_encode($r['box_public']),
            'sign_public' => base64_encode($r['sign_public']),
            'joined_epoch' => (int) $r['joined_epoch'],
            'verified' => $r['verified_at'] !== null,
            'verify_error' => $r['verify_error'] === null ? null : (string) $r['verify_error'],
            'verify_attempted_at' => $r['verify_attempted_at'] === null ? null : (string) $r['verify_attempted_at'],
        ], $stmt->fetchAll()));
    }

    /**
     * @param list<array{address: string, host: string, username: string, display_name: string, box_public: string, sign_public: string}> $members raw 32-byte keys
     */
    public function addRemoteMembers(int $conversationId, array $members, int $epoch, bool $verified): void
    {
        $stmt = $this->pdo->prepare(
            'INSERT INTO conversation_remote_members (conversation_id, address, host, username, display_name, box_public, sign_public, joined_epoch, verified_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE display_name = VALUES(display_name)'
        );
        foreach ($members as $m) {
            $stmt->execute([$conversationId, $m['address'], $m['host'], $m['username'], $m['display_name'], $m['box_public'], $m['sign_public'], $epoch, $verified ? gmdate('Y-m-d H:i:s.v') : null]);
        }
    }

    /** @param list<string> $addresses */
    public function removeRemoteMembers(int $conversationId, array $addresses, int $epoch): void
    {
        if ($addresses === []) {
            return;
        }
        $marks = implode(',', array_fill(0, count($addresses), '?'));
        $this->pdo->prepare("DELETE FROM conversation_remote_members WHERE conversation_id = ? AND address IN ($marks)")->execute([$conversationId, ...$addresses]);
        $this->pdo->prepare("UPDATE conversation_remote_devices SET removed_epoch = ? WHERE conversation_id = ? AND removed_epoch IS NULL AND address IN ($marks)")->execute([$epoch, $conversationId, ...$addresses]);
    }

    public function markRemoteVerified(int $conversationId, string $address): void
    {
        $this->pdo->prepare('UPDATE conversation_remote_members SET verified_at = NOW(3), verify_error = NULL, verify_attempted_at = NOW(3) WHERE conversation_id = ? AND address = ?')->execute([$conversationId, $address]);
    }

    /** Record why a remote member could not be proven; they stay unverified. */
    public function markRemoteUnverified(int $conversationId, string $address, string $reason): void
    {
        $this->pdo->prepare('UPDATE conversation_remote_members SET verify_error = ?, verify_attempted_at = NOW(3) WHERE conversation_id = ? AND address = ? AND verified_at IS NULL')
            ->execute([mb_substr($reason, 0, 255), $conversationId, $address]);
    }

    /** @return list<string> every other server with a member in this conversation */
    public function remoteHosts(int $conversationId): array
    {
        $stmt = $this->pdo->prepare('SELECT DISTINCT host FROM conversation_remote_members WHERE conversation_id = ? ORDER BY host');
        $stmt->execute([$conversationId]);

        return array_values(array_map(static fn ($h) => (string) $h, $stmt->fetchAll(PDO::FETCH_COLUMN)));
    }

    /** @param list<string> $deviceIds */
    public function addRemoteDevices(int $conversationId, string $address, array $deviceIds, int $epoch): void
    {
        $stmt = $this->pdo->prepare(
            'INSERT INTO conversation_remote_devices (conversation_id, address, device_id, joined_epoch, removed_epoch, revoked_at) VALUES (?, ?, ?, ?, NULL, NULL)
             ON DUPLICATE KEY UPDATE joined_epoch = VALUES(joined_epoch), removed_epoch = NULL, revoked_at = NULL'
        );
        foreach ($deviceIds as $deviceId) {
            $stmt->execute([$conversationId, $address, $deviceId, $epoch]);
        }
    }

    /**
     * Devices of remote members still in the tree.
     *
     * @return list<array{address: string, device_id: string, joined_epoch: int, revoked: bool}>
     */
    public function remoteDevices(int $conversationId): array
    {
        $stmt = $this->pdo->prepare('SELECT address, device_id, joined_epoch, revoked_at FROM conversation_remote_devices WHERE conversation_id = ? AND removed_epoch IS NULL ORDER BY address, device_id');
        $stmt->execute([$conversationId]);

        return array_values(array_map(static fn (array $r) => ['address' => (string) $r['address'], 'device_id' => (string) $r['device_id'], 'joined_epoch' => (int) $r['joined_epoch'], 'revoked' => $r['revoked_at'] !== null], $stmt->fetchAll()));
    }

    /** @param list<array{address: string, device_id: string}> $devices */
    public function removeRemoteDevices(int $conversationId, array $devices, int $epoch): void
    {
        $stmt = $this->pdo->prepare('UPDATE conversation_remote_devices SET removed_epoch = ? WHERE conversation_id = ? AND address = ? AND device_id = ? AND removed_epoch IS NULL');
        foreach ($devices as $d) {
            $stmt->execute([$epoch, $conversationId, $d['address'], $d['device_id']]);
        }
    }

    /**
     * A remote member's home server reported this device revoked. With `$originHost`,
     * only conversations hosted by that server are touched: a mirror takes an origin's
     * word for its own conversations, not for everyone else's.
     *
     * @return list<int> the conversations it still sits in
     */
    public function markRemoteDeviceRevoked(string $address, string $deviceId, ?string $originHost = null): array
    {
        $sql = 'SELECT d.conversation_id FROM conversation_remote_devices d JOIN conversations c ON c.id = d.conversation_id
                WHERE d.address = ? AND d.device_id = ? AND d.removed_epoch IS NULL';
        $args = [$address, $deviceId];
        if ($originHost !== null) {
            $sql .= ' AND c.origin_host = ?';
            $args[] = $originHost;
        }
        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($args);
        $ids = array_values(array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN)));
        if ($ids !== []) {
            $marks = implode(',', array_fill(0, count($ids), '?'));
            $this->pdo->prepare("UPDATE conversation_remote_devices SET revoked_at = NOW(3) WHERE address = ? AND device_id = ? AND removed_epoch IS NULL AND conversation_id IN ($marks)")
                ->execute([$address, $deviceId, ...$ids]);
        }

        return $ids;
    }

    public function deleteWelcome(int $conversationId, int $deviceId): void
    {
        $this->pdo->prepare('DELETE FROM mls_welcomes WHERE conversation_id = ? AND device_id = ?')->execute([$conversationId, $deviceId]);
    }

    /**
     * How much of the legacy v3 protocol is still in use, for planning its retirement.
     * A v3 conversation is ready to move to MLS when every member has an active device
     * (the upgrade refuses otherwise); waiting ones need someone to sign in first.
     *
     * @return array{v3: int, ready: int, waiting: int, members_without_device: int, mls_with_v3_history: int}
     */
    public function legacyCensus(): array
    {
        $noDevice = 'NOT EXISTS (SELECT 1 FROM devices d WHERE d.user_id = m.user_id AND d.revoked_at IS NULL)';
        $rows = $this->pdo->query(
            "SELECT c.id, (SELECT COUNT(*) FROM conversation_members m WHERE m.conversation_id = c.id AND $noDevice) AS without_device
             FROM conversations c WHERE c.protocol = 'v3'"
        );
        $counts = $rows === false ? [] : array_map('intval', $rows->fetchAll(PDO::FETCH_KEY_PAIR));
        $people = $this->pdo->query(
            "SELECT COUNT(DISTINCT m.user_id) FROM conversation_members m JOIN conversations c ON c.id = m.conversation_id WHERE c.protocol = 'v3' AND $noDevice"
        );
        $history = $this->pdo->query("SELECT COUNT(*) FROM conversations WHERE protocol = 'mls' AND v3_epochs > 0");
        $ready = count(array_filter($counts, static fn (int $n) => $n === 0));

        return [
            'v3' => count($counts),
            'ready' => $ready,
            'waiting' => count($counts) - $ready,
            'members_without_device' => $people === false ? 0 : (int) $people->fetchColumn(),
            'mls_with_v3_history' => $history === false ? 0 : (int) $history->fetchColumn(),
        ];
    }

    /**
     * @param array{source: string, serial: int|null, index: int|null} $entropy
     * @param array<int, string>                                    $sealedKeys
     */
    private function insertEpoch(int $conversationId, int $epoch, int $creatorId, array $entropy, array $sealedKeys): void
    {
        $this->pdo->prepare(
            'INSERT INTO conversation_epochs (conversation_id, epoch, key_source, entropy_serial, entropy_index, created_by) VALUES (?, ?, ?, ?, ?, ?)'
        )->execute([$conversationId, $epoch, $entropy['source'], $entropy['serial'], $entropy['index'], $creatorId]);

        $key = $this->pdo->prepare('INSERT INTO conversation_keys (conversation_id, epoch, user_id, sealed_key) VALUES (?, ?, ?, ?)');
        foreach ($sealedKeys as $userId => $sealed) {
            $key->execute([$conversationId, $epoch, $userId, $sealed]);
        }
    }
}
