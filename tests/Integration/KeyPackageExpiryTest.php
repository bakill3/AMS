<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\Mls\DeliveryService;
use Deost\Ams\Repository\DeviceRepository;

final class KeyPackageExpiryTest extends IntegrationTestCase
{
    /** @return array{id: int, device_id: string, row: int} */
    private function addDevice(array $user): array
    {
        $deviceId = bin2hex(random_bytes(16));
        $mlsKey = sodium_crypto_sign_keypair();
        $mlsPublic = sodium_crypto_sign_publickey($mlsKey);
        $sig = sodium_crypto_sign_detached(DeliveryService::bindingMessage($user['id'], $deviceId, base64_encode($mlsPublic)), $user['sign_secret']);
        $device = $this->appWithDatabase()->mls()->registerDevice($user['id'], $deviceId, 'laptop', base64_encode($mlsPublic), base64_encode($sig));

        return ['id' => $user['id'], 'device_id' => $deviceId, 'row' => (int) $device['id']];
    }

    public function testStalePackagesAreNeitherCountedNorClaimedAndAreDroppedOnPublish(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $bDev = $this->addDevice($bob);
        $fresh = static fn (int $n) => array_map(static fn () => base64_encode(random_bytes(120)), range(1, $n));

        self::assertSame(3, $app->mls()->publishKeyPackages($bob['id'], $bDev['device_id'], $fresh(3)));

        // Time passes: everything bob published is now older than the TTL.
        $app->pdo()->prepare('UPDATE key_packages SET created_at = NOW(3) - INTERVAL 31 DAY WHERE device_id = ?')->execute([$bDev['row']]);

        $devices = $app->mls()->devicesOf($bob['id']);
        self::assertSame(0, $devices[0]['packages'], 'stale packages are not counted, so the device tops up');

        $claimed = $app->mls()->claimKeyPackages($alice['id'], [$bob['username']]);
        self::assertNull($claimed['devices'][0]['key_package'], 'a stale package is never handed out');

        $stillThere = $app->pdo()->prepare('SELECT COUNT(*) FROM key_packages WHERE device_id = ?');
        $stillThere->execute([$bDev['row']]);
        self::assertSame(3, (int) $stillThere->fetchColumn());

        // The device comes back and publishes: the stale ones go, the new ones count.
        self::assertSame(2, $app->mls()->publishKeyPackages($bob['id'], $bDev['device_id'], $fresh(2)));
        $stillThere->execute([$bDev['row']]);
        self::assertSame(2, (int) $stillThere->fetchColumn());
        self::assertNotNull($app->mls()->claimKeyPackages($alice['id'], [$bob['username']])['devices'][0]['key_package']);
    }

    public function testTheTtlIsConfigurable(): void
    {
        $app = $this->appWithDatabase();
        $bob = $this->makeUser('bob');
        $bDev = $this->addDevice($bob);
        $app->mls()->publishKeyPackages($bob['id'], $bDev['device_id'], [base64_encode(random_bytes(120))]);
        $app->pdo()->prepare('UPDATE key_packages SET created_at = NOW(3) - INTERVAL 5 DAY WHERE device_id = ?')->execute([$bDev['row']]);

        self::assertSame(1, (new DeviceRepository($app->pdo(), 30))->unclaimedCount($bDev['row']));
        self::assertSame(0, (new DeviceRepository($app->pdo(), 3))->unclaimedCount($bDev['row']));
        self::assertSame(1, (new DeviceRepository($app->pdo(), 3))->discardExpired($bDev['row']));
    }
}
