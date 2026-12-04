<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Unit\Calls;

use Deost\Ams\Calls\IceServers;
use PHPUnit\Framework\TestCase;

final class IceServersTest extends TestCase
{
    public function testNothingConfiguredMeansDirectConnectionsOnly(): void
    {
        $ice = new IceServers([], [], null);

        self::assertSame([], $ice->forUser(7));
        self::assertFalse($ice->relayAvailable());
    }

    public function testTurnCredentialsFollowTheRestScheme(): void
    {
        $ice = new IceServers(['stun:stun.example.org:3478'], ['turn:turn.example.org:3478'], 'shared-secret', 600);
        $servers = $ice->forUser(42, 1_700_000_000);

        self::assertSame(['urls' => ['stun:stun.example.org:3478']], $servers[0]);
        self::assertSame('1700000600:42', $servers[1]['username'] ?? null);
        // coturn with use-auth-secret computes the same value from the username.
        self::assertSame(base64_encode(hash_hmac('sha1', '1700000600:42', 'shared-secret', true)), $servers[1]['credential'] ?? null);
        self::assertTrue($ice->relayAvailable());
    }

    public function testTurnWithoutASecretIsNotOffered(): void
    {
        $ice = new IceServers([], ['turn:turn.example.org'], '');

        self::assertSame([], $ice->forUser(1));
    }

    public function testOnlyIceUrlsAreAccepted(): void
    {
        self::assertSame(
            ['stun:a.example:3478', 'turns:b.example:5349'],
            IceServers::fromList(' stun:a.example:3478, https://evil.example ,turns:b.example:5349,,'),
        );
    }
}
