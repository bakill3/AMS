<?php

declare(strict_types=1);

namespace Deost\Ams\Repository;

use Deost\Ams\Crypto\Protocol;
use PDO;

final class MessageRepository
{
    private const COLUMNS = 'id, conversation_id, epoch, sender_id, device_id, sender_address, origin_message_id, version, counter, kind, nonce, ciphertext, signature, sealed_tag, created_at';

    public function __construct(private readonly PDO $pdo)
    {
    }

    /**
     * Store a version 3 envelope. Throws a PDOException (SQLSTATE 23000) when the counter
     * is already taken, which happens when two tabs of the same user race each other.
     *
     * @return array<string, mixed> the stored row
     */
    public function create(int $conversationId, int $epoch, int $senderId, int $counter, string $nonce, string $ciphertext, string $signature): array
    {
        $this->pdo->prepare('INSERT INTO messages (conversation_id, epoch, sender_id, version, counter, nonce, ciphertext, signature) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
            ->execute([$conversationId, $epoch, $senderId, Protocol::VERSION, $counter, $nonce, $ciphertext, $signature]);

        return $this->find((int) $this->pdo->lastInsertId()) ?? throw new \RuntimeException('Message vanished after insert.');
    }

    /**
     * Store an opaque MLS blob. The row keeps the sending device so recipients can
     * look up its signature key; the counter is only there to satisfy the v3
     * uniqueness rule, since MLS does its own ordering and replay protection.
     *
     * @return array<string, mixed> the stored row
     */
    public function createMls(int $conversationId, int $epoch, int $senderId, int $deviceRowId, string $kind, string $blob): array
    {
        $counter = $this->nextCounter($conversationId, $epoch, $senderId);
        $this->pdo->prepare('INSERT INTO messages (conversation_id, epoch, sender_id, device_id, version, counter, kind, nonce, ciphertext, signature) VALUES (?, ?, ?, ?, 4, ?, ?, NULL, ?, NULL)')
            ->execute([$conversationId, $epoch, $senderId, $deviceRowId, $counter, $kind, $blob]);

        return $this->find((int) $this->pdo->lastInsertId()) ?? throw new \RuntimeException('Message vanished after insert.');
    }

    /**
     * Store an MLS application message whose sender the server does not know. The tag
     * is unique per conversation, so a replayed blob is refused with SQLSTATE 23000.
     *
     * @return array<string, mixed> the stored row
     */
    public function createSealed(int $conversationId, int $epoch, string $blob, string $tag): array
    {
        $this->pdo->prepare('INSERT INTO messages (conversation_id, epoch, sender_id, device_id, version, counter, kind, nonce, ciphertext, signature, sealed_tag) VALUES (?, ?, NULL, NULL, 4, 0, ?, NULL, ?, NULL, ?)')
            ->execute([$conversationId, $epoch, 'message', $blob, $tag]);

        return $this->find((int) $this->pdo->lastInsertId()) ?? throw new \RuntimeException('Message vanished after insert.');
    }

    /** Whether a sealed post with this tag is already stored, so a replay can be refused before it is charged. */
    public function hasSealedTag(int $conversationId, string $tag): bool
    {
        $stmt = $this->pdo->prepare('SELECT 1 FROM messages WHERE conversation_id = ? AND sealed_tag = ?');
        $stmt->execute([$conversationId, $tag]);

        return $stmt->fetchColumn() !== false;
    }

    /**
     * Store an MLS row that arrived from another server, or that a local member sent
     * into a conversation hosted elsewhere. `originMessageId` is the id the hosting server
     * gave it; a second delivery of the same id returns the row already stored.
     *
     * @return array<string, mixed> the stored row
     */
    public function createFederated(int $conversationId, int $epoch, string $kind, string $blob, ?int $senderId, ?int $deviceRowId, ?string $senderAddress, ?int $originMessageId, ?string $tag = null): array
    {
        try {
            $counter = $senderId !== null ? $this->nextCounter($conversationId, $epoch, $senderId) : 0;
            $this->pdo->prepare('INSERT INTO messages (conversation_id, epoch, sender_id, device_id, sender_address, origin_message_id, version, counter, kind, nonce, ciphertext, signature, sealed_tag) VALUES (?, ?, ?, ?, ?, ?, 4, ?, ?, NULL, ?, NULL, ?)')
                ->execute([$conversationId, $epoch, $senderId, $deviceRowId, $senderAddress, $originMessageId, $counter, $kind, $blob, $tag]);
        } catch (\PDOException $e) {
            if ((string) $e->getCode() === '23000' && $originMessageId !== null && ($existing = $this->findByOrigin($conversationId, $originMessageId)) !== null) {
                return $existing;
            }
            throw $e;
        }

        return $this->find((int) $this->pdo->lastInsertId()) ?? throw new \RuntimeException('Message vanished after insert.');
    }

    /** @return array<string, mixed>|null */
    public function findByOrigin(int $conversationId, int $originMessageId): ?array
    {
        $stmt = $this->pdo->prepare('SELECT ' . self::COLUMNS . ' FROM messages WHERE conversation_id = ? AND origin_message_id = ?');
        $stmt->execute([$conversationId, $originMessageId]);
        $row = $stmt->fetch();

        return $row === false ? null : $row;
    }

    /** The counter the sender's next message in this epoch must carry. */
    public function nextCounter(int $conversationId, int $epoch, int $senderId): int
    {
        $stmt = $this->pdo->prepare('SELECT COALESCE(MAX(counter), 0) + 1 FROM messages WHERE conversation_id = ? AND epoch = ? AND sender_id = ?');
        $stmt->execute([$conversationId, $epoch, $senderId]);

        return (int) $stmt->fetchColumn();
    }

    /** @return array<string, mixed>|null */
    public function find(int $id): ?array
    {
        $stmt = $this->pdo->prepare('SELECT ' . self::COLUMNS . ' FROM messages WHERE id = ?');
        $stmt->execute([$id]);

        return $stmt->fetch() ?: null;
    }

    /**
     * The newest $limit messages (optionally older than $beforeId), oldest first.
     *
     * @return list<array<string, mixed>>
     */
    public function latest(int $conversationId, int $limit, ?int $beforeId = null): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT ' . self::COLUMNS . ' FROM messages
             WHERE conversation_id = ?' . ($beforeId !== null ? ' AND id < ?' : '') . '
             ORDER BY id DESC LIMIT ?'
        );
        $i = 1;
        $stmt->bindValue($i++, $conversationId, PDO::PARAM_INT);
        if ($beforeId !== null) {
            $stmt->bindValue($i++, $beforeId, PDO::PARAM_INT);
        }
        $stmt->bindValue($i, $limit, PDO::PARAM_INT);
        $stmt->execute();

        return array_values(array_reverse($stmt->fetchAll()));
    }

    /** @return list<array<string, mixed>> */
    public function after(int $conversationId, int $afterId, int $limit): array
    {
        $stmt = $this->pdo->prepare('SELECT ' . self::COLUMNS . ' FROM messages WHERE conversation_id = ? AND id > ? ORDER BY id ASC LIMIT ?');
        $stmt->bindValue(1, $conversationId, PDO::PARAM_INT);
        $stmt->bindValue(2, $afterId, PDO::PARAM_INT);
        $stmt->bindValue(3, $limit, PDO::PARAM_INT);
        $stmt->execute();

        return array_values($stmt->fetchAll());
    }

    public function countInEpoch(int $conversationId, int $epoch): int
    {
        $stmt = $this->pdo->prepare('SELECT COUNT(*) FROM messages WHERE conversation_id = ? AND epoch = ?');
        $stmt->execute([$conversationId, $epoch]);

        return (int) $stmt->fetchColumn();
    }

    /**
     * @param array<string, mixed> $row
     * @return array{id: int, conversation_id: int, epoch: int, sender_id: int|null, device_id: int|null, version: int, counter: int, kind: string, nonce: string|null, ciphertext: string, signature: string|null, sealed_tag: string|null, bytes: int, created_at: string}
     */
    public static function envelope(array $row): array
    {
        return [
            'id' => (int) $row['id'],
            'conversation_id' => (int) $row['conversation_id'],
            'epoch' => (int) $row['epoch'],
            'sender_id' => isset($row['sender_id']) ? (int) $row['sender_id'] : null,
            'version' => (int) $row['version'],
            'counter' => (int) $row['counter'],
            'device_id' => isset($row['device_id']) ? (int) $row['device_id'] : null,
            'sender_address' => isset($row['sender_address']) ? (string) $row['sender_address'] : null,
            'kind' => (string) ($row['kind'] ?? 'message'),
            'nonce' => $row['nonce'] === null ? null : base64_encode($row['nonce']),
            'ciphertext' => base64_encode($row['ciphertext']),
            'signature' => $row['signature'] === null ? null : base64_encode($row['signature']),
            'sealed_tag' => isset($row['sealed_tag']) ? base64_encode($row['sealed_tag']) : null,
            'bytes' => strlen($row['ciphertext']),
            'created_at' => (new \DateTimeImmutable($row['created_at'], new \DateTimeZone('UTC')))->format('Y-m-d\TH:i:s.v\Z'),
        ];
    }
}
