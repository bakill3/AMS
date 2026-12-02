<?php

declare(strict_types=1);

namespace Deost\Ams\Repository;

use Deost\Ams\Crypto\Protocol;
use PDO;

final class MessageRepository
{
    private const COLUMNS = 'id, conversation_id, epoch, sender_id, version, counter, nonce, ciphertext, signature, created_at';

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
     * @return array{id: int, conversation_id: int, epoch: int, sender_id: int, version: int, counter: int, nonce: string, ciphertext: string, signature: string, bytes: int, created_at: string}
     */
    public static function envelope(array $row): array
    {
        return [
            'id' => (int) $row['id'],
            'conversation_id' => (int) $row['conversation_id'],
            'epoch' => (int) $row['epoch'],
            'sender_id' => (int) $row['sender_id'],
            'version' => (int) $row['version'],
            'counter' => (int) $row['counter'],
            'nonce' => base64_encode($row['nonce']),
            'ciphertext' => base64_encode($row['ciphertext']),
            'signature' => base64_encode($row['signature']),
            'bytes' => strlen($row['ciphertext']),
            'created_at' => (new \DateTimeImmutable($row['created_at'], new \DateTimeZone('UTC')))->format('Y-m-d\TH:i:s.v\Z'),
        ];
    }
}
