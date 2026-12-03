<?php

declare(strict_types=1);

namespace Deost\Ams\Repository;

use PDO;
use PDOException;

final class UserRepository
{
    private const PUBLIC_COLUMNS = 'id, username, display_name, box_public, sign_public, created_at';
    private static ?string $dummyHash = null;

    public function __construct(private readonly PDO $pdo)
    {
    }

    /**
     * @param array{username: string, display_name: string, auth_key: string, kdf_salt: string, kdf_ops: int, kdf_mem: int, box_public: string, sign_public: string, identity_ciphertext: string} $account
     *
     * @throws DuplicateUsername
     */
    public function create(array $account): int
    {
        try {
            $this->pdo->prepare(
                'INSERT INTO users (username, display_name, auth_hash, kdf_salt, kdf_ops, kdf_mem, box_public, sign_public, identity_ciphertext)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
            )->execute([
                $account['username'],
                $account['display_name'],
                self::hash($account['auth_key']),
                $account['kdf_salt'],
                $account['kdf_ops'],
                $account['kdf_mem'],
                $account['box_public'],
                $account['sign_public'],
                $account['identity_ciphertext'],
            ]);
        } catch (PDOException $e) {
            if ((int) ($e->errorInfo[1] ?? 0) === 1062) {
                throw new DuplicateUsername("The username \"{$account['username']}\" is taken.", 0, $e);
            }
            throw $e;
        }

        return (int) $this->pdo->lastInsertId();
    }

    /** @return array<string, mixed>|null */
    public function findById(int $id): ?array
    {
        $stmt = $this->pdo->prepare('SELECT ' . self::PUBLIC_COLUMNS . ' FROM users WHERE id = ?');
        $stmt->execute([$id]);

        return self::normalise($stmt->fetch() ?: null);
    }

    /** @return array<string, mixed>|null */
    public function findByUsername(string $username): ?array
    {
        $stmt = $this->pdo->prepare('SELECT ' . self::PUBLIC_COLUMNS . ' FROM users WHERE username = ?');
        $stmt->execute([$username]);

        return self::normalise($stmt->fetch() ?: null);
    }

    /**
     * @param list<string> $usernames
     * @return list<array<string, mixed>>
     */
    public function findManyByUsername(array $usernames): array
    {
        if ($usernames === []) {
            return [];
        }
        $stmt = $this->pdo->prepare('SELECT ' . self::PUBLIC_COLUMNS . ' FROM users WHERE username IN (' . implode(',', array_fill(0, count($usernames), '?')) . ')');
        $stmt->execute(array_values($usernames));

        return array_values(array_filter(array_map(self::normalise(...), $stmt->fetchAll())));
    }

    /**
     * The parameters a browser needs to derive keys from a password.
     *
     * @return array{salt: string, ops: int, mem: int}|null
     */
    public function kdfParams(string $username): ?array
    {
        $stmt = $this->pdo->prepare('SELECT kdf_salt, kdf_ops, kdf_mem FROM users WHERE username = ?');
        $stmt->execute([$username]);
        $row = $stmt->fetch();

        return $row === false ? null : ['salt' => $row['kdf_salt'], 'ops' => (int) $row['kdf_ops'], 'mem' => (int) $row['kdf_mem']];
    }

    /**
     * Check a client-derived auth key in roughly constant time, whether or not the user exists.
     *
     * @return array<string, mixed>|null
     */
    public function verify(string $username, #[\SensitiveParameter] string $authKey): ?array
    {
        $stmt = $this->pdo->prepare('SELECT id, auth_hash FROM users WHERE username = ?');
        $stmt->execute([$username]);
        $row = $stmt->fetch() ?: null;

        if ($row === null) {
            password_verify($authKey, self::$dummyHash ??= self::hash(random_bytes(32)));

            return null;
        }
        if (!password_verify(base64_encode($authKey), $row['auth_hash'])) {
            return null;
        }

        return $this->findById((int) $row['id']);
    }

    /**
     * Replace the password-derived credentials after a recovery. The public keys, the
     * log entries and every device stay: the identity is the same, only its wrapping changed.
     */
    public function rotateCredentials(int $id, #[\SensitiveParameter] string $authKey, string $salt, int $ops, int $mem, string $identityCiphertext): void
    {
        $this->pdo->prepare('UPDATE users SET auth_hash = ?, kdf_salt = ?, kdf_ops = ?, kdf_mem = ?, identity_ciphertext = ? WHERE id = ?')
            ->execute([self::hash($authKey), $salt, $ops, $mem, $identityCiphertext, $id]);
    }

    public function saveRecovery(int $userId, string $authHash, string $wrappedIdentity): void
    {
        $this->pdo->prepare(
            'INSERT INTO recovery_keys (user_id, auth_hash, wrapped_identity) VALUES (?, ?, ?)
             ON DUPLICATE KEY UPDATE auth_hash = VALUES(auth_hash), wrapped_identity = VALUES(wrapped_identity), created_at = NOW(3)'
        )->execute([$userId, $authHash, $wrappedIdentity]);
    }

    public function deleteRecovery(int $userId): void
    {
        $this->pdo->prepare('DELETE FROM recovery_keys WHERE user_id = ?')->execute([$userId]);
    }

    /** @return array{user_id: int, auth_hash: string, wrapped_identity: string, created_at: string}|null */
    public function recoveryByUsername(string $username): ?array
    {
        $stmt = $this->pdo->prepare('SELECT r.user_id, r.auth_hash, r.wrapped_identity, r.created_at FROM recovery_keys r JOIN users u ON u.id = r.user_id WHERE u.username = ?');
        $stmt->execute([$username]);
        $row = $stmt->fetch();

        return $row === false ? null : ['user_id' => (int) $row['user_id'], 'auth_hash' => (string) $row['auth_hash'], 'wrapped_identity' => (string) $row['wrapped_identity'], 'created_at' => (string) $row['created_at']];
    }

    public function recoveryCreatedAt(int $userId): ?string
    {
        $stmt = $this->pdo->prepare('SELECT created_at FROM recovery_keys WHERE user_id = ?');
        $stmt->execute([$userId]);
        $value = $stmt->fetchColumn();

        return $value === false ? null : (string) $value;
    }

    /** @return array{identity_ciphertext: string, kdf_salt: string, kdf_ops: int, kdf_mem: int}|null */
    public function vault(int $id): ?array
    {
        $stmt = $this->pdo->prepare('SELECT identity_ciphertext, kdf_salt, kdf_ops, kdf_mem FROM users WHERE id = ?');
        $stmt->execute([$id]);
        $row = $stmt->fetch();

        return $row === false ? null : [
            'identity_ciphertext' => $row['identity_ciphertext'],
            'kdf_salt' => $row['kdf_salt'],
            'kdf_ops' => (int) $row['kdf_ops'],
            'kdf_mem' => (int) $row['kdf_mem'],
        ];
    }

    /**
     * People you could talk to: prefix match on username, substring on display name.
     *
     * @return list<array<string, mixed>>
     */
    /** The bucket a username falls in for private discovery: the first byte of a domain-separated SHA-256. */
    public static function discoveryBucket(string $username): int
    {
        return ord(hash('sha256', 'ams:discover:v1:' . $username, true)[0]);
    }

    /**
     * Everyone in one discovery bucket. The caller sent a bucket number, not a name, so
     * the server cannot tell which of these the client was after. Capped so a huge
     * deployment cannot be dumped one bucket at a time without many requests.
     *
     * @return list<array<string, mixed>>
     */
    public function discover(int $bucket, int $excludeId, int $limit = 200): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT ' . self::PUBLIC_COLUMNS . ' FROM users WHERE discovery_bucket = ? AND id <> ? ORDER BY id LIMIT ?'
        );
        $stmt->bindValue(1, $bucket, PDO::PARAM_INT);
        $stmt->bindValue(2, $excludeId, PDO::PARAM_INT);
        $stmt->bindValue(3, $limit, PDO::PARAM_INT);
        $stmt->execute();

        return array_values(array_filter(array_map(self::normalise(...), $stmt->fetchAll())));
    }

    private static function hash(#[\SensitiveParameter] string $authKey): string
    {
        return password_hash(base64_encode($authKey), defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_DEFAULT);
    }

    /**
     * @param array<string, mixed>|null $row
     * @return array<string, mixed>|null
     */
    private static function normalise(?array $row): ?array
    {
        if ($row === null) {
            return null;
        }

        return [
            'id' => (int) $row['id'],
            'username' => $row['username'],
            'display_name' => $row['display_name'],
            'box_public' => base64_encode($row['box_public']),
            'sign_public' => base64_encode($row['sign_public']),
            'created_at' => $row['created_at'],
        ];
    }
}
