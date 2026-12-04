<?php

declare(strict_types=1);

namespace Deost\Ams\Repository;

use PDO;

/**
 * Encrypted attachments: the blob (nonce ‖ ciphertext) is stored on disk, this is its index.
 * The server never sees file names, types or contents; those travel inside the message.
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

    /** @return array{id: string, conversation_id: int, uploader_id: int, bytes: int, chunks: int|null, complete: bool}|null */
    public function find(string $id): ?array
    {
        $stmt = $this->pdo->prepare('SELECT id, conversation_id, uploader_id, bytes, chunks, complete FROM attachments WHERE id = ?');
        $stmt->execute([$id]);
        $row = $stmt->fetch();

        return $row === false ? null : [
            'id' => $row['id'],
            'conversation_id' => (int) $row['conversation_id'],
            'uploader_id' => (int) $row['uploader_id'],
            'bytes' => (int) $row['bytes'],
            'chunks' => $row['chunks'] === null ? null : (int) $row['chunks'],
            'complete' => (bool) $row['complete'],
        ];
    }

    /** Register a chunked upload; its chunks arrive one by one. */
    public function createChunked(string $id, int $conversationId, int $uploaderId, int $chunks): void
    {
        $this->pdo->prepare('INSERT INTO attachments (id, conversation_id, uploader_id, bytes, chunks, complete) VALUES (?, ?, ?, 0, ?, 0)')
            ->execute([$id, $conversationId, $uploaderId, $chunks]);
    }

    /** Store one sealed chunk. Sending the same chunk again replaces it (a retried request). */
    public function storeChunk(string $id, int $index, string $blob): void
    {
        $this->ensureDirectory();
        if (file_put_contents($this->chunkPath($id, $index), $blob, LOCK_EX) === false) {
            throw new \RuntimeException('Unable to store the chunk.');
        }
        $this->pdo->prepare('INSERT INTO attachment_chunks (attachment_id, idx, bytes) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE bytes = VALUES(bytes)')
            ->execute([$id, $index, strlen($blob)]);
    }

    /** @return list<int> indexes of the chunks stored so far */
    public function receivedChunks(string $id): array
    {
        $stmt = $this->pdo->prepare('SELECT idx FROM attachment_chunks WHERE attachment_id = ? ORDER BY idx');
        $stmt->execute([$id]);

        return array_values(array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN)));
    }

    public function markComplete(string $id): void
    {
        $this->pdo->prepare('UPDATE attachments SET complete = 1, bytes = (SELECT COALESCE(SUM(bytes), 0) FROM attachment_chunks WHERE attachment_id = ?) WHERE id = ?')
            ->execute([$id, $id]);
    }

    public function countIncomplete(int $uploaderId): int
    {
        $stmt = $this->pdo->prepare('SELECT COUNT(*) FROM attachments WHERE uploader_id = ? AND complete = 0');
        $stmt->execute([$uploaderId]);

        return (int) $stmt->fetchColumn();
    }

    /**
     * Delete chunked uploads that were never finished within $maxAge seconds, with their
     * chunk files. Bounded per call, so it can run on the request path.
     *
     * @return int how many were removed
     */
    public function pruneIncomplete(int $maxAge, int $limit = 20): int
    {
        $stmt = $this->pdo->prepare('SELECT id, chunks FROM attachments WHERE complete = 0 AND created_at < NOW(3) - INTERVAL ? SECOND LIMIT ' . max(1, $limit));
        $stmt->execute([$maxAge]);
        $rows = $stmt->fetchAll();
        foreach ($rows as $row) {
            for ($i = 0; $i < (int) $row['chunks']; $i++) {
                @unlink($this->chunkPath((string) $row['id'], $i));
            }
            $this->pdo->prepare('DELETE FROM attachments WHERE id = ? AND complete = 0')->execute([$row['id']]);
        }

        return count($rows);
    }

    public function chunkPath(string $id, int $index): string
    {
        return $this->path($id) . '.' . $index;
    }

    private function ensureDirectory(): void
    {
        if (!is_dir($this->directory) && !mkdir($this->directory, 0750, true) && !is_dir($this->directory)) {
            throw new \RuntimeException('Unable to create the attachment directory.');
        }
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
