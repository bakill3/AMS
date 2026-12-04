<?php

declare(strict_types=1);

namespace Deost\Ams\Account;

use Deost\Ams\Http\HttpError;
use Deost\Ams\Realtime\EventBus;
use PDO;

/**
 * Settings an account keeps across its devices, sealed in the browser. The server holds
 * one opaque blob per name and a version: a write names the version it replaces, so two
 * devices editing at once cannot silently overwrite each other (the loser gets 409,
 * reloads, merges and retries).
 */
final class SealedBlobs
{
    /** Names a client may store. Each is a distinct setting, never free-form. */
    public const NAMES = ['folders'];
    public const MAX_BYTES = 16384;
    /** Blobs are padded to this granularity, so the size says little about the contents. */
    public const PAD = 256;

    public function __construct(private readonly PDO $pdo, private readonly EventBus $events)
    {
    }

    /** @return array{name: string, version: int, blob: string|null} */
    public function get(int $userId, string $name): array
    {
        $this->requireName($name);
        $stmt = $this->pdo->prepare('SELECT version, sealed FROM account_blobs WHERE user_id = ? AND name = ?');
        $stmt->execute([$userId, $name]);
        $row = $stmt->fetch();

        return $row === false
            ? ['name' => $name, 'version' => 0, 'blob' => null]
            : ['name' => $name, 'version' => (int) $row['version'], 'blob' => base64_encode((string) $row['sealed'])];
    }

    /** @return array{name: string, version: int, blob: string|null} */
    public function put(int $userId, string $name, int $expectedVersion, string $blobBase64): array
    {
        $this->requireName($name);
        $blob = base64_decode($blobBase64, true);
        if ($blob === false || $blob === '' || strlen($blob) > self::MAX_BYTES || strlen($blob) % self::PAD !== 0) {
            throw new HttpError(422, 'The blob must be base64, padded to ' . self::PAD . '-byte blocks, at most ' . self::MAX_BYTES . ' bytes.');
        }
        if ($expectedVersion === 0) {
            $stmt = $this->pdo->prepare('INSERT IGNORE INTO account_blobs (user_id, name, version, sealed) VALUES (?, ?, 1, ?)');
            $stmt->execute([$userId, $name, $blob]);
        } else {
            $stmt = $this->pdo->prepare('UPDATE account_blobs SET version = version + 1, sealed = ? WHERE user_id = ? AND name = ? AND version = ?');
            $stmt->execute([$blob, $userId, $name, $expectedVersion]);
        }
        if ($stmt->rowCount() !== 1) {
            throw new HttpError(409, 'Another device changed this first. Load it again and retry.');
        }
        $current = $this->get($userId, $name);
        $this->events->publish([$userId], 'account.blob', ['name' => $name, 'version' => $current['version']]);

        return $current;
    }

    private function requireName(string $name): void
    {
        if (!in_array($name, self::NAMES, true)) {
            throw new HttpError(404, 'Unknown setting.');
        }
    }
}
