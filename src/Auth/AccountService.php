<?php

declare(strict_types=1);

namespace Deost\Ams\Auth;

use Deost\Ams\Crypto\Protocol;
use Deost\Ams\Crypto\Vault;
use Deost\Ams\Http\HttpError;
use Deost\Ams\Repository\DuplicateUsername;
use Deost\Ams\Repository\UserRepository;
use Deost\Ams\Transparency\TransparencyLog;

/**
 * Zero-knowledge accounts: the password never reaches the server.
 *
 * The browser stretches the password with Argon2id into an *auth key* (sent, then
 * hashed again server-side) and an *unlock key* (kept, used to encrypt the private
 * keys). The server can authenticate you, but cannot decrypt your identity.
 */
final class AccountService
{
    private const IDENTITY_BLOB_BYTES = Protocol::NONCE_BYTES + 32 + 64 + 16;

    public function __construct(
        private readonly UserRepository $users,
        private readonly TransparencyLog $log,
        private readonly Vault $vault,
    ) {
    }

    /**
     * KDF parameters for a username. Unknown usernames get a stable decoy salt, so this
     * endpoint does not reveal who has an account.
     *
     * @return array{salt: string, ops: int, mem: int}
     */
    public function kdfParams(string $username): array
    {
        $valid = self::validUsername($username);
        $username = $valid ?? self::normalise($username);
        $params = $valid === null ? null : $this->users->kdfParams($valid);
        if ($params !== null) {
            return ['salt' => base64_encode($params['salt']), 'ops' => $params['ops'], 'mem' => $params['mem']];
        }

        return [
            'salt' => base64_encode($this->vault->derive("decoy-salt:{$username}", Protocol::SALT_BYTES)),
            'ops' => Protocol::KDF_OPS,
            'mem' => Protocol::KDF_MEM,
        ];
    }

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed> the new user
     */
    public function register(array $input): array
    {
        $username = self::normalise((string) ($input['username'] ?? ''));
        $valid = self::validUsername($username);
        $displayName = trim(preg_replace('/\s+/u', ' ', (string) ($input['display_name'] ?? '')) ?? '');

        if ($valid === null) {
            throw new HttpError(422, 'Usernames are 3-24 characters: letters, numbers and underscores.');
        }
        if (mb_strlen($displayName) > 48) {
            throw new HttpError(422, 'Display names are limited to 48 characters.');
        }

        [$ops, $mem] = self::checkedKdfParams($input);

        $account = [
            'username' => $username,
            'display_name' => $displayName !== '' ? $displayName : $username,
            'auth_key' => self::bytes($input, 'auth_key', 32),
            'kdf_salt' => self::bytes($input, 'kdf_salt', Protocol::SALT_BYTES),
            'kdf_ops' => $ops,
            'kdf_mem' => $mem,
            'box_public' => self::bytes($input, 'box_public', 32),
            'sign_public' => self::bytes($input, 'sign_public', 32),
            'identity_ciphertext' => self::bytes($input, 'identity_ciphertext', self::IDENTITY_BLOB_BYTES),
        ];

        try {
            $id = $this->users->create($account);
        } catch (DuplicateUsername) {
            throw new HttpError(422, 'That username is already taken.');
        }

        $this->log->append($id, $username, $account['box_public'], $account['sign_public']);

        return $this->users->findById($id) ?? throw new \RuntimeException('User vanished after insert.');
    }

    /** @return array<string, mixed>|null */
    public function login(string $username, string $authKeyB64): ?array
    {
        $username = self::validUsername($username);
        $authKey = base64_decode($authKeyB64, true);
        if ($username === null || $authKey === false || strlen($authKey) !== 32) {
            return null;
        }

        return $this->users->verify($username, $authKey);
    }

    /**
     * Store a recovery key: the hash of a key that proves possession of the recovery code,
     * and the identity wrapped under a second key derived from the same code. The code
     * itself exists only on whatever the user wrote it on.
     *
     * @param array<string, mixed> $input
     * @return array{enabled: bool, created_at: ?string}
     */
    public function setRecovery(int $userId, array $input): array
    {
        $this->users->saveRecovery(
            $userId,
            hash('sha256', self::bytes($input, 'recovery_auth', 32), true),
            self::bytes($input, 'wrapped_identity', self::IDENTITY_BLOB_BYTES),
        );

        return $this->recoveryStatus($userId);
    }

    /** @return array{enabled: bool, created_at: ?string} */
    public function recoveryStatus(int $userId): array
    {
        $at = $this->users->recoveryCreatedAt($userId);

        return ['enabled' => $at !== null, 'created_at' => $at];
    }

    /** @return array{enabled: bool, created_at: ?string} */
    public function removeRecovery(int $userId): array
    {
        $this->users->deleteRecovery($userId);

        return $this->recoveryStatus($userId);
    }

    /**
     * First half of a recovery: prove the code, get the wrapped identity back. Unknown
     * usernames, accounts without a recovery key and wrong codes all fail the same way.
     */
    public function startRecovery(string $username, string $recoveryAuthB64): ?string
    {
        $row = $this->verifiedRecovery($username, $recoveryAuthB64);

        return $row === null ? null : base64_encode($row['wrapped_identity']);
    }

    /**
     * Second half: the browser opened the identity and sealed it under a new password.
     * Public keys, log entries, devices and passkeys are untouched.
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>|null the user, or null when the code does not match
     */
    public function finishRecovery(string $username, string $recoveryAuthB64, array $input): ?array
    {
        $row = $this->verifiedRecovery($username, $recoveryAuthB64);
        if ($row === null) {
            return null;
        }
        [$ops, $mem] = self::checkedKdfParams($input);
        $this->users->rotateCredentials(
            $row['user_id'],
            self::bytes($input, 'auth_key', 32),
            self::bytes($input, 'kdf_salt', Protocol::SALT_BYTES),
            $ops,
            $mem,
            self::bytes($input, 'identity_ciphertext', self::IDENTITY_BLOB_BYTES),
        );

        return $this->users->findById($row['user_id']);
    }

    /** @return array{user_id: int, auth_hash: string, wrapped_identity: string, created_at: string}|null */
    private function verifiedRecovery(string $username, string $recoveryAuthB64): ?array
    {
        $auth = base64_decode($recoveryAuthB64, true);
        $valid = self::validUsername($username);
        $row = $valid === null ? null : $this->users->recoveryByUsername($valid);
        $expected = $row === null ? hash('sha256', random_bytes(32), true) : $row['auth_hash'];
        $ok = $auth !== false && strlen($auth) === 32 && hash_equals($expected, hash('sha256', $auth, true));

        return $ok && $row !== null ? $row : null;
    }

    /** @return array<string, mixed> what a browser needs to unlock this account's private keys */
    public function vaultFor(int $userId): array
    {
        $vault = $this->users->vault($userId) ?? throw new HttpError(404, 'Account not found.');

        return [
            'identity_ciphertext' => base64_encode($vault['identity_ciphertext']),
            'kdf' => ['salt' => base64_encode($vault['kdf_salt']), 'ops' => $vault['kdf_ops'], 'mem' => $vault['kdf_mem']],
        ];
    }

    public static function normalise(string $username): string
    {
        return strtolower(trim($username));
    }

    /**
     * The username as registration would store it, or null when registration could not
     * have created it. The users table compares names case- and accent-insensitively, so
     * "ａlice" or "álice" would otherwise find alice; anything that is looked up or
     * counted under a name goes through here first (internal review 2, finding 6).
     */
    public static function validUsername(string $username): ?string
    {
        $username = self::normalise($username);

        return preg_match('/^[a-z0-9_]{3,24}$/D', $username) === 1 ? $username : null;
    }

    /**
     * The client's Argon2id parameters, between the protocol floor and a fixed ceiling.
     *
     * @param array<string, mixed> $input
     * @return array{0: int, 1: int} ops, mem
     */
    private static function checkedKdfParams(array $input): array
    {
        $ops = (int) ($input['kdf_ops'] ?? 0);
        $mem = (int) ($input['kdf_mem'] ?? 0);
        if ($ops < Protocol::KDF_OPS || $ops > 10 || $mem < Protocol::KDF_MEM || $mem > 512 * 1024 * 1024) {
            throw new HttpError(422, 'Key-derivation parameters are too weak.');
        }

        return [$ops, $mem];
    }

    /** @param array<string, mixed> $input */
    private static function bytes(array $input, string $field, int $length): string
    {
        $raw = is_string($input[$field] ?? null) ? base64_decode($input[$field], true) : false;
        if ($raw === false || strlen($raw) !== $length) {
            throw new HttpError(422, "Invalid {$field}.");
        }

        return $raw;
    }
}
