<?php

declare(strict_types=1);

namespace Deost\Ams\Support;

use PDO;

final class Database
{
    public static function connect(): PDO
    {
        $dsn = sprintf(
            'mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4',
            Env::get('DB_HOST', '127.0.0.1'),
            Env::int('DB_PORT', 3306),
            Env::get('DB_NAME', 'ams'),
        );

        $pdo = new PDO(
            $dsn,
            Env::get('DB_USER', Env::get('DB_USERNAME', 'ams')),
            Env::get('DB_PASSWORD', ''),
            [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false,
                PDO::ATTR_STRINGIFY_FETCHES => false,
                PDO::ATTR_TIMEOUT => 5,
            ],
        );
        $pdo->exec("SET time_zone = '+00:00'");

        return $pdo;
    }

    /** Run a parameterless query; PDO::query() can return false, this never does. */
    public static function run(PDO $pdo, string $sql): \PDOStatement
    {
        $stmt = $pdo->query($sql);
        if ($stmt === false) {
            throw new \RuntimeException('Query failed: ' . $sql);
        }

        return $stmt;
    }

    /** Tables of the protocol-v1 schema (server-side encryption), oldest first to drop. */
    private const V1_TABLES = ['messages', 'conversation_members', 'conversations', 'users'];

    /** Does the database still hold the protocol-v1 schema? */
    public static function hasLegacySchema(PDO $pdo): bool
    {
        $stmt = $pdo->query("SELECT COUNT(*) FROM information_schema.COLUMNS
                             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'users' AND COLUMN_NAME = 'password_hash'");

        return $stmt !== false && (int) $stmt->fetchColumn() > 0;
    }

    /** Drop every AMS table (both schema versions). Destroys all data. */
    public static function dropAll(PDO $pdo): void
    {
        $pdo->exec('SET FOREIGN_KEY_CHECKS = 0');
        foreach ([...self::V1_TABLES, 'transparency_log', 'transparency_cosignatures', 'passkeys', 'attachments', 'conversation_keys', 'conversation_epochs', 'entropy_batches', 'device_sync', 'conversation_devices', 'mls_welcomes', 'key_packages', 'devices', 'federation_remote_users', 'federation_peers', 'recovery_keys', 'conversation_remote_members', 'conversation_remote_devices', 'federation_outbox', 'attachment_chunks', 'account_blobs', 'community_members', 'communities'] as $table) {
            $pdo->exec("DROP TABLE IF EXISTS `{$table}`");
        }
        $pdo->exec('SET FOREIGN_KEY_CHECKS = 1');
    }

    /**
     * Apply database/schema.sql. Every statement is idempotent (CREATE ... IF NOT EXISTS).
     */
    public static function migrate(PDO $pdo, string $schemaFile): int
    {
        if (self::hasLegacySchema($pdo)) {
            throw new \RuntimeException(
                'This database uses the v1 schema (server-side encryption), which v2 cannot read. '
                . 'Run `php bin/ams migrate --fresh` to recreate it - this deletes all existing data.'
            );
        }

        $sql = file_get_contents($schemaFile);
        if ($sql === false) {
            throw new \RuntimeException("Unable to read schema: {$schemaFile}");
        }

        $sql = preg_replace('/^\s*--.*$/m', '', $sql) ?? $sql;
        $count = 0;
        foreach (preg_split('/;\s*(?:\r?\n|$)/', $sql) ?: [] as $statement) {
            if (trim($statement) !== '') {
                $pdo->exec($statement);
                $count++;
            }
        }

        return $count;
    }
}
