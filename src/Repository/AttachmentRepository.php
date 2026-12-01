<?php

declare(strict_types=1);

namespace Deost\Ams\Repository;

use PDO;

/**
 * Encrypted attachments: the blob (nonce ‖ ciphertext) is stored on disk, this is its index.
 * The server never sees file names, types or contents - those travel inside the message.
 */
final class AttachmentRepository
{
    public function __construct(private readonly PDO $pdo, private readonly string $directory)
    {
    }

    public function store(string $id, int $conversationId, int $uploaderId, string $blob): void
    {
        if (!is_dir($this->directory) && !mkdir($this->directory, 0750, true) && !is_dir($this->directory)) {
            throw new \RuntimeException('Unable to create the attachment directory.');
        }

        $this->pdo->prepare('INSERT INTO attachments (id, conversation_id, uploader_id, bytes) VALUES (?, ?, ?, ?)')
            ->execute([$id, $conversationId, $uploaderId, strlen($blob)]);

        if (file_put_contents($this->path($id), $blob, LOCK_EX) === false) {
            $this->pdo->prepare('DELETE FROM attachments WHERE id = ?')->execute([$id]);
            throw new \RuntimeException('Unable to store the attachment.');
        }
    }

    /** @return array{id: string, conversation_id: int, bytes: int}|null */
    public function find(string $id): ?array
    {
        $stmt = $this->pdo->prepare('SELECT id, conversation_id, bytes FROM attachments WHERE id = ?');
        $stmt->execute([$id]);
        $row = $stmt->fetch();

        return $row === false ? null : ['id' => $row['id'], 'conversation_id' => (int) $row['conversation_id'], 'bytes' => (int) $row['bytes']];
    }

    public function exists(string $id): bool
    {
        return $this->find($id) !== null;
    }

    public function path(string $id): string
    {
        if (preg_match('/^[0-9a-f]{32}$/', $id) !== 1) {
            throw new \InvalidArgumentException('Invalid attachment id.');
        }

        return $this->directory . DIRECTORY_SEPARATOR . $id;
    }
}
