<?php

declare(strict_types=1);

namespace Deost\Ams\Crypto;

/**
 * AMS end-to-end protocol, version 2 - the reference implementation.
 *
 * The browser (public/assets/crypto.js) implements the exact same construction with
 * libsodium.js. The server only ever uses this class to *verify* signatures, to seed
 * demo data, and in tests; it never holds a private key or a conversation key.
 *
 *   Account        password ──Argon2id(salt)──▶ 64 bytes = auth key ‖ unlock key
 *                  auth key   → sent to the server (which stores an Argon2id hash of it)
 *                  unlock key → never leaves the browser; encrypts the private keys
 *
 *   Identity       X25519 (box) + Ed25519 (sign) key pairs, created in the browser
 *
 *   Conversation   key = BLAKE2b-256(domain ‖ random.org noise ‖ 32 local random bytes)
 *                  sealed to each member with crypto_box_seal (X25519 + XSalsa20-Poly1305)
 *                  rotated into a new epoch whenever the membership changes
 *
 *   Message        payload JSON → padded to a size bucket → XChaCha20-Poly1305
 *                  AAD binds conversation, epoch and sender; Ed25519 signs the ciphertext
 */
final class Protocol
{
    public const VERSION = 2;
    public const KDF_OPS = SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE;
    public const KDF_MEM = SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE;
    public const SALT_BYTES = SODIUM_CRYPTO_PWHASH_SALTBYTES;
    public const KEY_BYTES = 32;
    public const NONCE_BYTES = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
    public const SIGNATURE_BYTES = SODIUM_CRYPTO_SIGN_BYTES;
    public const SEALED_KEY_BYTES = self::KEY_BYTES + SODIUM_CRYPTO_BOX_SEALBYTES;
    /** Padded plaintext sizes: an observer learns only which bucket a message falls in. */
    public const PAD_BUCKETS = [256, 1024, 4096, 16384, 65536];

    /**
     * Stretch a password into two independent 32-byte keys.
     *
     * @return array{auth: string, unlock: string}
     */
    public static function deriveKeys(#[\SensitiveParameter] string $password, string $salt, int $ops = self::KDF_OPS, int $mem = self::KDF_MEM): array
    {
        $out = sodium_crypto_pwhash(64, $password, $salt, $ops, $mem, SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13);

        return ['auth' => substr($out, 0, 32), 'unlock' => substr($out, 32, 32)];
    }

    /** @return array{box_public: string, box_secret: string, sign_public: string, sign_secret: string} */
    public static function newIdentity(): array
    {
        $box = sodium_crypto_box_keypair();
        $sign = sodium_crypto_sign_keypair();

        return [
            'box_public' => sodium_crypto_box_publickey($box),
            'box_secret' => sodium_crypto_box_secretkey($box),
            'sign_public' => sodium_crypto_sign_publickey($sign),
            'sign_secret' => sodium_crypto_sign_secretkey($sign),
        ];
    }

    /** Encrypt the private keys (box ‖ sign secret) with a key only the user can derive. */
    public static function sealIdentity(#[\SensitiveParameter] string $boxSecret, #[\SensitiveParameter] string $signSecret, #[\SensitiveParameter] string $wrapKey, string $context): string
    {
        $nonce = random_bytes(self::NONCE_BYTES);

        return $nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($boxSecret . $signSecret, $context, $nonce, $wrapKey);
    }

    /** @return array{box_secret: string, sign_secret: string} */
    public static function openIdentity(string $blob, #[\SensitiveParameter] string $wrapKey, string $context): array
    {
        $plain = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(substr($blob, self::NONCE_BYTES), $context, substr($blob, 0, self::NONCE_BYTES), $wrapKey);
        if ($plain === false || strlen($plain) !== 32 + 64) {
            throw new CryptoException('Unable to unlock the identity: wrong password?');
        }

        return ['box_secret' => substr($plain, 0, 32), 'sign_secret' => substr($plain, 32)];
    }

    public static function identityContext(string $username): string
    {
        return "ams:identity:v2:{$username}";
    }

    public static function passkeyContext(string $username): string
    {
        return "ams:identity-passkey:v2:{$username}";
    }

    /**
     * Mix atmospheric noise (if any) with fresh local randomness into a conversation key.
     * Even if the noise were known to everyone, the 32 local bytes keep the key secret.
     */
    public static function mixKey(?string $noise): string
    {
        return sodium_crypto_generichash("ams:key-mix:v2\0" . ($noise ?? '') . random_bytes(32), '', self::KEY_BYTES);
    }

    public static function sealKey(#[\SensitiveParameter] string $key, string $recipientBoxPublic): string
    {
        return sodium_crypto_box_seal($key, $recipientBoxPublic);
    }

    public static function openKey(string $sealed, string $boxPublic, #[\SensitiveParameter] string $boxSecret): string
    {
        $key = sodium_crypto_box_seal_open($sealed, sodium_crypto_box_keypair_from_secretkey_and_publickey($boxSecret, $boxPublic));
        if ($key === false || strlen($key) !== self::KEY_BYTES) {
            throw new CryptoException('Unable to open the conversation key.');
        }

        return $key;
    }

    /** ISO/IEC 7816-4 padding up to the next size bucket. */
    public static function pad(string $data): string
    {
        $length = strlen($data) + 1;
        foreach (self::PAD_BUCKETS as $bucket) {
            if ($length <= $bucket) {
                return $data . "\x80" . str_repeat("\0", $bucket - $length);
            }
        }
        throw new CryptoException('Payload too large.');
    }

    public static function unpad(string $data): string
    {
        $trimmed = rtrim($data, "\0");
        if ($trimmed === '' || $trimmed[-1] !== "\x80") {
            throw new CryptoException('Invalid padding.');
        }

        return substr($trimmed, 0, -1);
    }

    public static function messageAad(int $conversationId, int $epoch, int $senderId): string
    {
        return "ams:msg:v2:{$conversationId}:{$epoch}:{$senderId}";
    }

    public static function signedBytes(int $conversationId, int $epoch, int $senderId, string $nonce, string $ciphertext): string
    {
        return "ams:sig:v2:{$conversationId}:{$epoch}:{$senderId}:" . $nonce . $ciphertext;
    }

    /**
     * @param array<string, mixed> $payload
     * @return array{nonce: string, ciphertext: string, signature: string}
     */
    public static function encryptMessage(array $payload, #[\SensitiveParameter] string $key, int $conversationId, int $epoch, int $senderId, #[\SensitiveParameter] string $signSecret): array
    {
        $nonce = random_bytes(self::NONCE_BYTES);
        $ciphertext = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
            self::pad(json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)),
            self::messageAad($conversationId, $epoch, $senderId),
            $nonce,
            $key,
        );
        if ($signSecret === '') {
            throw new CryptoException('Missing signing key.');
        }
        $signature = sodium_crypto_sign_detached(self::signedBytes($conversationId, $epoch, $senderId, $nonce, $ciphertext), $signSecret);

        return ['nonce' => $nonce, 'ciphertext' => $ciphertext, 'signature' => $signature];
    }

    public static function verifySignature(int $conversationId, int $epoch, int $senderId, string $nonce, string $ciphertext, string $signature, string $signPublic): bool
    {
        if (strlen($signature) !== self::SIGNATURE_BYTES || strlen($signPublic) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            return false;
        }

        return sodium_crypto_sign_verify_detached($signature, self::signedBytes($conversationId, $epoch, $senderId, $nonce, $ciphertext), $signPublic);
    }

    /** @return array<string, mixed> */
    public static function decryptMessage(string $nonce, string $ciphertext, #[\SensitiveParameter] string $key, int $conversationId, int $epoch, int $senderId): array
    {
        $padded = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt($ciphertext, self::messageAad($conversationId, $epoch, $senderId), $nonce, $key);
        if ($padded === false) {
            throw new CryptoException('Message failed authentication.');
        }

        $payload = json_decode(self::unpad($padded), true);
        if (!is_array($payload)) {
            throw new CryptoException('Malformed message payload.');
        }

        return $payload;
    }

    /** Short, comparable fingerprint of a conversation key (keyed BLAKE2b, 64 bits shown). */
    public static function fingerprint(#[\SensitiveParameter] string $key): string
    {
        return bin2hex(substr(sodium_crypto_generichash($key, 'ams-fingerprint-v1', 16), 0, 8));
    }

    /** Safety number for a person's identity: compare it out of band to rule out a key swap. */
    public static function safetyNumber(string $signPublic, string $boxPublic): string
    {
        $digest = sodium_crypto_generichash($signPublic . $boxPublic, 'ams-safety-number-v2', 32);
        $groups = [];
        for ($i = 0; $i < 6; $i++) {
            $word = unpack('N', substr($digest, $i * 4, 4));
            $groups[] = str_pad((string) ((is_array($word) ? (int) $word[1] : 0) % 100000), 5, '0', STR_PAD_LEFT);
        }

        return implode(' ', $groups);
    }
}
