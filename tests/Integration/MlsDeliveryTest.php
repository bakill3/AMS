<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\Mls\DeliveryService;

/**
 * The server never opens an MLS blob, so these tests feed it opaque bytes and
 * check the rules it does enforce: device bindings, one-time key packages,
 * epoch ordering and membership. The real ratchets run in core/tests and in the
 * browser e2e.
 */
final class MlsDeliveryTest extends IntegrationTestCase
{
    /** @return array{id: int, device_id: string, row: int} */
    private function addDevice(array $user, string $label = 'laptop'): array
    {
        $deviceId = bin2hex(random_bytes(16));
        $mlsKey = sodium_crypto_sign_keypair();
        $mlsPublic = sodium_crypto_sign_publickey($mlsKey);
        $sig = sodium_crypto_sign_detached(DeliveryService::bindingMessage($user['id'], $deviceId, base64_encode($mlsPublic)), $user['sign_secret']);
        $device = $this->appWithDatabase()->mls()->registerDevice($user['id'], $deviceId, $label, base64_encode($mlsPublic), base64_encode($sig));

        return ['id' => $user['id'], 'device_id' => $deviceId, 'row' => $device['id']];
    }

    private static function blob(int $len = 80): string
    {
        return base64_encode(random_bytes($len));
    }

    public function testDeviceBindingMustBeSignedByTheIdentityKey(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $mallory = $this->makeUser('mallory');
        $deviceId = bin2hex(random_bytes(16));
        $mlsPublic = sodium_crypto_sign_publickey(sodium_crypto_sign_keypair());
        $wrong = sodium_crypto_sign_detached(DeliveryService::bindingMessage($alice['id'], $deviceId, base64_encode($mlsPublic)), $mallory['sign_secret']);

        $this->assertHttpError(422, fn () => $app->mls()->registerDevice($alice['id'], $deviceId, 'x', base64_encode($mlsPublic), base64_encode($wrong)));

        $before = $app->transparency()->head()['tree_size'];
        $d = $this->addDevice($alice);
        self::assertSame($before + 1, $app->transparency()->head()['tree_size'], 'device bindings are logged');
        $entries = $app->transparency()->entriesFor($alice['id']);
        $types = array_map(static fn ($e) => json_decode($e['payload'], true)['type'], $entries);
        self::assertSame(['identity', 'device'], $types);
        self::assertSame($d['device_id'], json_decode(end($entries)['payload'], true)['device_id']);
    }

    public function testKeyPackagesAreClaimedOnce(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $carol = $this->makeUser('carol');
        $bobDev = $this->addDevice($bob);

        $this->assertHttpError(422, fn () => $app->mls()->publishKeyPackages($bob['id'], $bobDev['device_id'], ['not base64!']));
        self::assertSame(2, $app->mls()->publishKeyPackages($bob['id'], $bobDev['device_id'], [self::blob(), self::blob()]));

        $first = $app->mls()->claimKeyPackages($alice['id'], [$bob['username']]);
        self::assertCount(1, $first['devices']);
        self::assertNotNull($first['devices'][0]['key_package']);

        $second = $app->mls()->claimKeyPackages($carol['id'], [$bob['username']]);
        self::assertNotSame($first['devices'][0]['key_package'], $second['devices'][0]['key_package'], 'each claim consumes a package');

        $third = $app->mls()->claimKeyPackages($alice['id'], [$bob['username']]);
        self::assertNull($third['devices'][0]['key_package'], 'pool exhausted: device listed without a package');

        $this->assertHttpError(404, fn () => $app->mls()->claimKeyPackages($alice['id'], ['nobody_here']));
    }

    public function testCommitsAreOrderedByEpochAndMembership(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $carol = $this->makeUser('carol');
        $mallory = $this->makeUser('mallory');
        $aDev = $this->addDevice($alice);
        $bDev = $this->addDevice($bob);
        $cDev = $this->addDevice($carol);
        $mDev = $this->addDevice($mallory);

        $groupId = bin2hex(random_bytes(16));
        $created = $app->mls()->create($alice['id'], $aDev['device_id'], 'group', [$bob['username']], 'Rust club', $groupId, self::blob(), [(string) $bDev['row'] => self::blob(200)]);
        $cid = $created['conversation']['id'];
        self::assertSame('mls', $created['conversation']['protocol']);
        self::assertSame($groupId, $created['conversation']['group_id']);
        self::assertSame(1, $created['conversation']['current_epoch']);

        // Welcome lands in Bob's device inbox, not Carol's.
        self::assertCount(1, $app->mls()->welcomes($bob['id'], $bDev['device_id']));
        self::assertCount(0, $app->mls()->welcomes($carol['id'], $cDev['device_id']));
        $app->mls()->ackWelcome($bob['id'], $bDev['device_id'], $cid);
        self::assertCount(0, $app->mls()->welcomes($bob['id'], $bDev['device_id']));

        // A welcome for a device that is not being added is refused.
        $this->assertHttpError(422, fn () => $app->mls()->commit($alice['id'], $aDev['device_id'], $cid, 1, self::blob(), [(string) $mDev['row'] => self::blob()], [], []));

        // Non-members cannot send or commit.
        $this->assertHttpError(404, fn () => $app->mls()->send($mallory['id'], $mDev['device_id'], $cid, 1, self::blob()));
        $this->assertHttpError(404, fn () => $app->mls()->commit($mallory['id'], $mDev['device_id'], $cid, 1, self::blob(), [], [], []));

        // Messages must name the current epoch.
        $this->assertHttpError(409, fn () => $app->mls()->send($bob['id'], $bDev['device_id'], $cid, 2, self::blob()));
        $sent = $app->mls()->send($bob['id'], $bDev['device_id'], $cid, 1, self::blob());
        self::assertSame('message', $sent['message']['kind']);
        self::assertSame(4, $sent['message']['version']);
        self::assertNull($sent['message']['nonce']);

        // Add Carol: epoch 2, welcome for her device.
        $r = $app->mls()->commit($alice['id'], $aDev['device_id'], $cid, 1, self::blob(), [(string) $cDev['row'] => self::blob()], [$carol['username']], []);
        self::assertSame(2, $r['conversation']['current_epoch']);
        self::assertCount(1, $app->mls()->welcomes($carol['id'], $cDev['device_id']));
        self::assertContains($carol['id'], array_column($r['conversation']['members'], 'id'));

        // A stale commit (epoch 1 again) loses.
        $this->assertHttpError(409, fn () => $app->mls()->commit($bob['id'], $bDev['device_id'], $cid, 1, self::blob(), [], [], []));

        // Remove Bob: epoch 3; Bob is out.
        $r = $app->mls()->commit($carol['id'], $cDev['device_id'], $cid, 2, self::blob(), [], [], [$bob['username']]);
        self::assertSame(3, $r['conversation']['current_epoch']);
        self::assertNotContains($bob['id'], array_column($r['conversation']['members'], 'id'));
        $this->assertHttpError(404, fn () => $app->mls()->send($bob['id'], $bDev['device_id'], $cid, 3, self::blob()));

        // History: a commit is stored under the epoch it was sent in. Carol joined at
        // epoch 2, so she sees her own removal commit (sent in epoch 2) but neither
        // Bob's epoch-1 message nor the epoch-1 commit that added her: she learned
        // about that one through her Welcome instead.
        $history = $app->chat()->history($carol['id'], $cid, null, null);
        self::assertSame(['commit'], array_column($history['messages'], 'kind'));
        self::assertSame([2], array_column($history['messages'], 'epoch'));
        self::assertSame($cDev['row'], $history['messages'][0]['device_id']);
    }

    public function testRevokedDevicesCannotAct(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $aDev = $this->addDevice($alice);
        $bDev = $this->addDevice($bob);
        $old = $this->addDevice($alice, 'old phone');

        self::assertCount(2, $app->mls()->devicesOf($alice['id']));
        $app->mls()->revokeDevice($alice['id'], $old['device_id']);
        self::assertCount(1, $app->mls()->devicesOf($alice['id']));

        $this->assertHttpError(403, fn () => $app->mls()->publishKeyPackages($alice['id'], $old['device_id'], [self::blob()]));
        $this->assertHttpError(403, fn () => $app->mls()->create($alice['id'], $old['device_id'], 'direct', [$bob['username']], null, bin2hex(random_bytes(16)), self::blob(), [(string) $bDev['row'] => self::blob()]));
        $this->assertHttpError(404, fn () => $app->mls()->revokeDevice($bob['id'], $aDev['device_id']), "another account's device looks like no device");
    }
}
