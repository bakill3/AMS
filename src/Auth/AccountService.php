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
        $username = self::normalise($username);
        $params = $this->users->kdfParams($username);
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
        $displayName = trim(preg_replace('/\s+/u', ' ', (string) ($input['display_name'] ?? '')) ?? '');

        if (preg_match('/^[a-z0-9_]{3,24}$/', $username) !== 1) {
            throw new HttpError(422, 'Usernames are 3-24 characters: letters, numbers and underscores.');
        }
        if (mb_strlen($displayName) > 48) {
            throw new HttpError(422, 'Display names are limited to 48 characters.');
        }

        $ops = (int) ($input['kdf_ops'] ?? 0);
        $mem = (int) ($input['kdf_mem'] ?? 0);
        if ($ops < Protocol::KDF_OPS || $ops > 10 || $mem < Protocol::KDF_MEM || $mem > 512 * 1024 * 1024) {
            throw new HttpError(422, 'Key-derivation parameters are too weak.');
        }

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
        $authKey = base64_decode($authKeyB64, true);
        if ($authKey === false || strlen($authKey) !== 32) {
            return null;
        }

        return $this->users->verify(self::normalise($username), $authKey);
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
