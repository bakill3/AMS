<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Unit\Mls;

use Deost\Ams\Mls\SuitePolicy;
use PHPUnit\Framework\TestCase;

/** The server-side copy of the browser's ciphersuite floor; needs no database. */
final class SuiteFloorTest extends TestCase
{
    public function testOnlyHybridSuitesPass(): void
    {
        self::assertSame([], SuitePolicy::belowFloor(SuitePolicy::HYBRID_SUITES));
        self::assertContains(SuitePolicy::DEFAULT_SUITE, SuitePolicy::HYBRID_SUITES);
        self::assertSame(
            ['MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519', 'MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519'],
            SuitePolicy::belowFloor([SuitePolicy::DEFAULT_SUITE, 'MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519', 'MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519']),
        );
    }

    public function testTheListMatchesTheBrowserFloor(): void
    {
        $js = (string) file_get_contents(dirname(__DIR__, 3) . '/public/assets/mls.js');
        self::assertSame(1, preg_match('/const MINIMUM_SUITES = new Set\(\[(.*?)\]\);/s', $js, $m), 'MINIMUM_SUITES not found in mls.js');
        preg_match_all("/'([A-Za-z0-9_]+)'/", $m[1], $suites);
        self::assertSame(SuitePolicy::HYBRID_SUITES, $suites[1]);
    }
}
