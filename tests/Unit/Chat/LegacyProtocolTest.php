<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Unit\Chat;

use Deost\Ams\Chat\LegacyProtocol;
use PHPUnit\Framework\TestCase;

final class LegacyProtocolTest extends TestCase
{
    public function testUnsetMeansAllowAsBefore(): void
    {
        self::assertSame(LegacyProtocol::Allow, LegacyProtocol::fromEnv(null));
        self::assertSame(LegacyProtocol::Allow, LegacyProtocol::fromEnv(''));
        self::assertTrue(LegacyProtocol::Allow->allowsCreate());
        self::assertTrue(LegacyProtocol::Allow->allowsWrite());
    }

    public function testEachStepOnlyRefusesMore(): void
    {
        $noNew = LegacyProtocol::fromEnv(' No-New ');
        self::assertSame(LegacyProtocol::NoNew, $noNew);
        self::assertFalse($noNew->allowsCreate());
        self::assertTrue($noNew->allowsWrite());

        $readOnly = LegacyProtocol::fromEnv('read-only');
        self::assertFalse($readOnly->allowsCreate());
        self::assertFalse($readOnly->allowsWrite());
    }

    public function testATypoFailsLoudlyInsteadOfFallingBackToAllow(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        LegacyProtocol::fromEnv('readonly');
    }
}
