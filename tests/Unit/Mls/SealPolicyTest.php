<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Unit\Mls;

use Deost\Ams\Mls\SealPolicy;
use PHPUnit\Framework\TestCase;

/** CLASSICAL_SEALS and the history header the server checks; needs no database. */
final class SealPolicyTest extends TestCase
{
    public function testParsesTheSetting(): void
    {
        self::assertSame(SealPolicy::Allow, SealPolicy::fromEnv(null));
        self::assertSame(SealPolicy::Allow, SealPolicy::fromEnv(''));
        self::assertSame(SealPolicy::Allow, SealPolicy::fromEnv('allow'));
        self::assertSame(SealPolicy::Refuse, SealPolicy::fromEnv(' Refuse '));
        self::assertTrue(SealPolicy::Allow->acceptsClassical());
        self::assertFalse(SealPolicy::Refuse->acceptsClassical());
        $this->expectException(\InvalidArgumentException::class);
        SealPolicy::fromEnv('maybe');
    }

    public function testRecognisesOnlyTheHybridHistoryHeader(): void
    {
        self::assertTrue(SealPolicy::labelledHybridHistory("AMS-PQ\x01\x01" . random_bytes(1136)));
        self::assertFalse(SealPolicy::labelledHybridHistory("AMS-PQ\x01\x02" . random_bytes(1136)), 'a backup is not history');
        self::assertFalse(SealPolicy::labelledHybridHistory("AMS-PQ\x02\x01" . random_bytes(1136)), 'unknown version');
        self::assertFalse(SealPolicy::labelledHybridHistory(sodium_crypto_box_seal('x', sodium_crypto_box_publickey(sodium_crypto_box_keypair()))));
        self::assertFalse(SealPolicy::labelledHybridHistory('AMS-PQ'));
    }

    public function testTheHeaderMatchesTheCoreAndTheBrowser(): void
    {
        $root = dirname(__DIR__, 3);
        $rust = (string) file_get_contents($root . '/core/src/pq_seal.rs');
        self::assertStringContainsString('pub const MAGIC: &[u8; 6] = b"AMS-PQ";', $rust);
        self::assertStringContainsString('pub const VERSION_XWING_HPKE: u8 = 1;', $rust);
        self::assertStringContainsString('DeviceHistory = 1,', $rust);
        $js = (string) file_get_contents($root . '/public/assets/pq-seal.js');
        self::assertStringContainsString("const MAGIC = C.utf8('AMS-PQ');", $js);
        self::assertStringContainsString('history: 1,', $js);
    }
}
