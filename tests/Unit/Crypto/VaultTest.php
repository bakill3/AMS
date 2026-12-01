<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Unit\Crypto;

use Deost\Ams\Crypto\CryptoException;
use Deost\Ams\Crypto\Vault;
use PHPUnit\Framework\TestCase;

final class VaultTest extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ams-vault-' . bin2hex(random_bytes(6));
    }

    protected function tearDown(): void
    {
        @unlink($this->dir . DIRECTORY_SEPARATOR . 'app.key');
        @rmdir($this->dir);
    }

    public function testDerivesIndependentStableSubKeys(): void
    {
        $vault = new Vault(random_bytes(32));

        self::assertSame($vault->derive('a'), $vault->derive('a'));
        self::assertNotSame($vault->derive('a'), $vault->derive('b'));
        self::assertSame(16, strlen($vault->derive('salt', 16)));
        self::assertNotSame($vault->derive('a'), (new Vault(random_bytes(32)))->derive('a'));
    }

    public function testRejectsMasterKeysOfTheWrongSize(): void
    {
        $this->expectException(CryptoException::class);
        new Vault(random_bytes(16));
    }

    public function testLoadsAppKeyFromTheEnvironmentFormat(): void
    {
        $raw = random_bytes(32);

        self::assertSame((new Vault($raw))->derive('x'), Vault::load(Vault::encodeAppKey($raw), $this->dir)->derive('x'));
    }

    public function testRejectsMalformedAppKey(): void
    {
        $this->expectException(CryptoException::class);
        Vault::load('base64:not-a-real-key', $this->dir);
    }

    public function testGeneratesAKeyFileOnceAndReusesIt(): void
    {
        self::assertTrue(Vault::generateKeyFile($this->dir));
        self::assertFalse(Vault::generateKeyFile($this->dir), 'An existing key must never be overwritten.');
        self::assertSame(Vault::load(null, $this->dir)->derive('x'), Vault::load(null, $this->dir)->derive('x'));
    }

    public function testExplainsWhatToDoWhenNoKeyExists(): void
    {
        $this->expectException(CryptoException::class);
        $this->expectExceptionMessage('key:generate');
        Vault::load(null, $this->dir);
    }
}
