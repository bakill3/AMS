<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Unit\Crypto;

use Deost\Ams\Crypto\CryptoException;
use Deost\Ams\Crypto\Protocol;
use PHPUnit\Framework\TestCase;

/**
 * The end-to-end protocol. The browser implements the same construction; these tests pin
 * down the properties both sides rely on.
 */
final class ProtocolTest extends TestCase
{
    /** @var array{box_public: string, box_secret: string, sign_public: string, sign_secret: string} */
    private array $alice;
    private string $key;

    protected function setUp(): void
    {
        $this->alice = Protocol::newIdentity();
        $this->key = Protocol::mixKey(random_bytes(32));
    }

    public function testPasswordDerivesTwoIndependentDeterministicKeys(): void
    {
        $salt = random_bytes(Protocol::SALT_BYTES);
        $a = Protocol::deriveKeys('correct horse battery staple', $salt);
        $b = Protocol::deriveKeys('correct horse battery staple', $salt);

        self::assertSame($a, $b);
        self::assertNotSame($a['auth'], $a['unlock'], 'The key sent to the server must differ from the one that unlocks the identity.');
        self::assertNotSame($a['auth'], Protocol::deriveKeys('correct horse battery staple', random_bytes(16))['auth']);
    }

    public function testIdentityUnlocksOnlyWithTheRightKeyAndUsername(): void
    {
        $unlock = random_bytes(32);
        $blob = Protocol::sealIdentity($this->alice['box_secret'], $this->alice['sign_secret'], $unlock, Protocol::identityContext('alice'));

        self::assertSame(
            ['box_secret' => $this->alice['box_secret'], 'sign_secret' => $this->alice['sign_secret']],
            Protocol::openIdentity($blob, $unlock, Protocol::identityContext('alice')),
        );

        foreach ([[random_bytes(32), 'alice'], [$unlock, 'mallory']] as [$wrongKey, $wrongUser]) {
            try {
                Protocol::openIdentity($blob, $wrongKey, Protocol::identityContext($wrongUser));
                self::fail('Identity opened with the wrong key or username.');
            } catch (CryptoException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testMixingKeepsKeysSecretEvenWhenTheNoiseIsPublic(): void
    {
        $noise = str_repeat("\x42", 32);
        $keys = array_map(static fn () => Protocol::mixKey($noise), range(1, 50));

        self::assertCount(50, array_unique($keys), 'Local randomness must make every key unique.');
        self::assertSame(32, strlen($keys[0]));
        self::assertNotSame(Protocol::mixKey(null), Protocol::mixKey(null));
    }

    public function testSealedKeysOpenOnlyForTheRecipient(): void
    {
        $sealed = Protocol::sealKey($this->key, $this->alice['box_public']);
        self::assertSame(Protocol::SEALED_KEY_BYTES, strlen($sealed));
        self::assertSame($this->key, Protocol::openKey($sealed, $this->alice['box_public'], $this->alice['box_secret']));

        $eve = Protocol::newIdentity();
        $this->expectException(CryptoException::class);
        Protocol::openKey($sealed, $eve['box_public'], $eve['box_secret']);
    }

    public function testMessagesRoundTripWithVerifiedSignatures(): void
    {
        $payload = ['v' => 2, 'id' => 'abc', 'ts' => 1, 'text' => "Atmospheric noise ⛈️ — 雷 🔐\nline two"];
        $sealed = Protocol::encryptMessage($payload, $this->key, 7, 1, 42, 5, $this->alice['sign_secret']);

        self::assertTrue(Protocol::verifySignature(7, 1, 42, 5, $sealed['nonce'], $sealed['ciphertext'], $sealed['signature'], $this->alice['sign_public']));
        self::assertSame($payload, Protocol::decryptMessage($sealed['nonce'], $sealed['ciphertext'], $this->key, 7, 1, 42, 5));
        self::assertStringNotContainsString('Atmospheric', $sealed['ciphertext']);
    }

    public function testPaddingHidesMessageLength(): void
    {
        $short = Protocol::encryptMessage(['text' => 'hi'], $this->key, 1, 1, 1, 1, $this->alice['sign_secret']);
        $longer = Protocol::encryptMessage(['text' => str_repeat('x', 180)], $this->key, 1, 1, 1, 1, $this->alice['sign_secret']);

        self::assertSame(strlen($short['ciphertext']), strlen($longer['ciphertext']));
        self::assertSame(256 + 16, strlen($short['ciphertext']));
        self::assertSame('payload', Protocol::unpad(Protocol::pad('payload')));
        self::assertSame(1024, strlen(Protocol::pad(str_repeat('a', 300))));
    }

    public function testSignaturesBindConversationEpochAndSender(): void
    {
        $s = Protocol::encryptMessage(['text' => 'pay 10'], $this->key, 7, 1, 42, 3, $this->alice['sign_secret']);
        $verify = fn (int $c, int $e, int $u, int $n = 3) => Protocol::verifySignature($c, $e, $u, $n, $s['nonce'], $s['ciphertext'], $s['signature'], $this->alice['sign_public']);

        self::assertFalse($verify(8, 1, 42), 'moved to another conversation');
        self::assertFalse($verify(7, 2, 42), 'replayed into another epoch');
        self::assertFalse($verify(7, 1, 43), 'attributed to another sender');
        self::assertFalse($verify(7, 1, 42, 4), 'counter changed');
        self::assertTrue($verify(7, 1, 42));
        self::assertFalse(Protocol::verifySignature(7, 1, 42, 3, $s['nonce'], $s['ciphertext'], $s['signature'], Protocol::newIdentity()['sign_public']), 'signed by someone else');
    }

    public function testTamperedCiphertextIsRejected(): void
    {
        $s = Protocol::encryptMessage(['text' => 'secret'], $this->key, 1, 1, 1, 1, $this->alice['sign_secret']);
        $tampered = $s['ciphertext'];
        $tampered[10] = chr(ord($tampered[10]) ^ 1);

        self::assertFalse(Protocol::verifySignature(1, 1, 1, 1, $s['nonce'], $tampered, $s['signature'], $this->alice['sign_public']));
        $this->expectException(CryptoException::class);
        Protocol::decryptMessage($s['nonce'], $tampered, $this->key, 1, 1, 1, 1);
    }

    public function testCounterIsBoundIntoTheCiphertext(): void
    {
        $s = Protocol::encryptMessage(['text' => 'third'], $this->key, 7, 1, 42, 3, $this->alice['sign_secret']);
        self::assertSame('third', Protocol::decryptMessage($s['nonce'], $s['ciphertext'], $this->key, 7, 1, 42, 3)['text']);

        $this->expectException(CryptoException::class);
        Protocol::decryptMessage($s['nonce'], $s['ciphertext'], $this->key, 7, 1, 42, 4);
    }

    public function testLegacyVersionTwoEnvelopesStillOpen(): void
    {
        // Built the way v2 clients did it: no counter anywhere.
        $nonce = random_bytes(Protocol::NONCE_BYTES);
        $ciphertext = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(Protocol::pad('{"text":"old"}'), 'ams:msg:v2:7:1:42', $nonce, $this->key);
        $signature = sodium_crypto_sign_detached('ams:sig:v2:7:1:42:' . $nonce . $ciphertext, $this->alice['sign_secret']);

        self::assertTrue(Protocol::verifySignature(7, 1, 42, 0, $nonce, $ciphertext, $signature, $this->alice['sign_public'], Protocol::LEGACY_VERSION));
        self::assertFalse(Protocol::verifySignature(7, 1, 42, 1, $nonce, $ciphertext, $signature, $this->alice['sign_public']), 'a v2 envelope does not pass as v3');
        self::assertSame('old', Protocol::decryptMessage($nonce, $ciphertext, $this->key, 7, 1, 42, 0, Protocol::LEGACY_VERSION)['text']);
    }

    public function testCountersStartAtOne(): void
    {
        $this->expectException(CryptoException::class);
        Protocol::encryptMessage(['text' => 'x'], $this->key, 1, 1, 1, 0, $this->alice['sign_secret']);
    }

    public function testFingerprintsAndSafetyNumbersAreStable(): void
    {
        self::assertMatchesRegularExpression('/^[0-9a-f]{16}$/', Protocol::fingerprint($this->key));
        self::assertSame(Protocol::fingerprint($this->key), Protocol::fingerprint($this->key));
        self::assertMatchesRegularExpression('/^(\d{5} ){5}\d{5}$/', Protocol::safetyNumber($this->alice['sign_public'], $this->alice['box_public']));
        self::assertNotSame(
            Protocol::safetyNumber($this->alice['sign_public'], $this->alice['box_public']),
            Protocol::safetyNumber(Protocol::newIdentity()['sign_public'], $this->alice['box_public']),
        );
    }
}
