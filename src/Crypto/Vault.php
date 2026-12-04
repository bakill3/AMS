<?php

declare(strict_types=1);

namespace Deost\Ams\Crypto;

/**
 * The server's own secret (APP_KEY).
 *
 * In protocol v2 the server holds no message keys, so this secret only derives
 * server-side material: the transparency-log signing key and the decoy KDF salts
 * that hide which usernames exist. Losing it never exposes a message.
 */
final class Vault
{
    private const KEY_FILE = 'app.key';

    public function __construct(#[\SensitiveParameter] private readonly string $masterKey)
    {
        if (strlen($masterKey) !== 32) {
            throw new CryptoException('The master key must be exactly 32 bytes.');
        }
    }

    /**
     * Resolve the master key from APP_KEY ("base64:...") or from a key file in $storageDir.
     */
    public static function load(?string $appKey, string $storageDir): self
    {
        if ($appKey !== null && $appKey !== '') {
            return new self(self::decodeAppKey($appKey));
        }

        $file = rtrim($storageDir, '/\\') . DIRECTORY_SEPARATOR . self::KEY_FILE;
        if (!is_file($file)) {
            throw new CryptoException('No master key found. Set APP_KEY or run `php bin/ams key:generate`.');
        }

        $raw = file_get_contents($file);
        if ($raw === false) {
            throw new CryptoException("Unable to read master key file: {$file}");
        }

        return new self(self::decodeAppKey(trim($raw)));
    }

    /** Create storage/app.key if it does not exist. Returns true when a new key was written. */
    public static function generateKeyFile(string $storageDir): bool
    {
        $file = rtrim($storageDir, '/\\') . DIRECTORY_SEPARATOR . self::KEY_FILE;
        if (is_file($file)) {
            return false;
        }

        if (!is_dir($storageDir) && !mkdir($storageDir, 0750, true) && !is_dir($storageDir)) {
            throw new CryptoException("Unable to create storage directory: {$storageDir}");
        }

        // Containers sharing the storage volume may all get here at once. Write the key
        // aside, then link it into place, which fails if another process got there first:
        // nobody reads a half-written key, and the first key written is the only one.
        $tmp = $file . '.' . bin2hex(random_bytes(6)) . '.tmp';
        if (file_put_contents($tmp, self::encodeAppKey(random_bytes(32)) . "\n") === false) {
            throw new CryptoException("Unable to write master key file: {$file}");
        }
        @chmod($tmp, 0600);
        $created = @link($tmp, $file);
        @unlink($tmp);
        if (!$created && !is_file($file)) {
            throw new CryptoException("Unable to write master key file: {$file}");
        }

        return $created;
    }

    public static function encodeAppKey(#[\SensitiveParameter] string $raw): string
    {
        return 'base64:' . base64_encode($raw);
    }

    public static function decodeAppKey(#[\SensitiveParameter] string $encoded): string
    {
        $payload = str_starts_with($encoded, 'base64:') ? substr($encoded, 7) : $encoded;
        $raw = base64_decode($payload, true);

        if ($raw === false || strlen($raw) !== 32) {
            throw new CryptoException('APP_KEY must be "base64:" followed by 32 base64-encoded bytes.');
        }

        return $raw;
    }

    /** Derive independent 32-byte sub-keys for distinct purposes (BLAKE2b keyed by the master key). */
    public function derive(string $context, int $length = 32): string
    {
        return sodium_crypto_generichash("ams:derive:v2:{$context}", $this->masterKey, $length);
    }
}
