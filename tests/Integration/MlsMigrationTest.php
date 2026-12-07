<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\Crypto\Protocol;
use Deost\Ams\Mls\DeliveryService;

/**
 * A v3 conversation moves onto MLS without losing its history: the v3 epochs stay
 * readable with the keys members already hold, the next epoch belongs to the group,
 * and the server refuses v3 traffic from then on.
 */
final class MlsMigrationTest extends IntegrationTestCase
{
    /** @return array{id: int, device_id: string, row: int} */
    private function addDevice(array $user): array
    {
        $deviceId = bin2hex(random_bytes(16));
        $mlsKey = sodium_crypto_sign_keypair();
        $mlsPublic = sodium_crypto_sign_publickey($mlsKey);
        $sig = sodium_crypto_sign_detached(DeliveryService::bindingMessage($user['id'], $deviceId, base64_encode($mlsPublic)), $user['sign_secret']);
        $device = $this->appWithDatabase()->mls()->registerDevice($user['id'], $deviceId, 'laptop', base64_encode($mlsPublic), base64_encode($sig));

        return ['id' => $user['id'], 'device_id' => $deviceId, 'row' => $device['id']];
    }

    private static function blob(int $len = 80): string
    {
        return base64_encode(random_bytes($len));
    }

    public function testV3ConversationMovesOntoMlsAndKeepsItsHistory(): void
    {
        $app = $this->appWithDatabase();
        $chat = $app->chat();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $carol = $this->makeUser('carol');

        // A v3 group with one message, then a rotation: two v3 epochs of history.
        $k1 = Protocol::mixKey(null);
        $cid = $chat->create($alice['id'], 'group', [$bob['username'], $carol['username']], 'Old timers', $app->entropy()->draw($alice['id'])['draw_id'], self::seal($k1, [$alice, $bob, $carol]))['conversation']['id'];
        $m = Protocol::encryptMessage(['text' => 'before'], $k1, $cid, 1, $alice['id'], 1, $alice['sign_secret']);
        $chat->send($alice['id'], $cid, 1, 1, $m['nonce'], $m['ciphertext'], $m['signature']);
        $k2 = Protocol::mixKey(null);
        $chat->rotate($alice['id'], $cid, 1, $app->entropy()->draw($alice['id'])['draw_id'], self::seal($k2, [$alice, $bob, $carol]));
        self::assertSame(2, $chat->conversation($alice['id'], $cid)['current_epoch']);

        $aDev = $this->addDevice($alice);
        $bDev = $this->addDevice($bob);
        $groupId = bin2hex(random_bytes(16));

        // Carol has no device: moving now would lock her out, so the server refuses.
        $this->assertHttpError(409, fn () => $app->mls()->migrate($alice['id'], $aDev['device_id'], $cid, 2, $groupId, self::blob(), [(string) $bDev['row'] => self::blob(200)]), 'carol');

        $cDev = $this->addDevice($carol);
        // The epoch must be current.
        $this->assertHttpError(409, fn () => $app->mls()->migrate($alice['id'], $aDev['device_id'], $cid, 1, $groupId, self::blob(), [(string) $bDev['row'] => self::blob(), (string) $cDev['row'] => self::blob()]));

        $r = $app->mls()->migrate($alice['id'], $aDev['device_id'], $cid, 2, $groupId, self::blob(), [(string) $bDev['row'] => self::blob(), (string) $cDev['row'] => self::blob()]);
        $c = $r['conversation'];
        self::assertSame('mls', $c['protocol']);
        self::assertSame(2, $c['v3_epochs']);
        self::assertSame(3, $c['current_epoch']);
        self::assertSame($groupId, $c['group_id']);
        self::assertSame('commit', $r['message']['kind']);
        self::assertSame(2, $r['message']['epoch'], 'the founding commit sits under the last v3 epoch');
        self::assertEqualsCanonicalizing([$aDev['row'], $bDev['row'], $cDev['row']], array_column($c['devices'], 'id'));
        self::assertCount(1, $app->mls()->welcomes($bob['id'], $bDev['device_id']));
        self::assertCount(1, $app->mls()->welcomes($carol['id'], $cDev['device_id']));

        // Bob still gets both v3 keys, so the old history stays readable.
        $bobView = $chat->conversation($bob['id'], $cid);
        self::assertSame([1, 2], array_column($bobView['keys'], 'epoch'));
        self::assertSame($k1, Protocol::openKey(base64_decode($bobView['keys'][0]['sealed_key']), $bob['box_public'], $bob['box_secret']));
        $history = $chat->history($bob['id'], $cid, null, null);
        self::assertSame(['message', 'commit'], array_column($history['messages'], 'kind'));
        self::assertSame([3, 4], array_column($history['messages'], 'version'));

        // No more v3 traffic, no second migration, MLS traffic in the new epoch.
        $m2 = Protocol::encryptMessage(['text' => 'late'], $k2, $cid, 2, $bob['id'], 1, $bob['sign_secret']);
        $this->assertHttpError(422, fn () => $chat->send($bob['id'], $cid, 2, 1, $m2['nonce'], $m2['ciphertext'], $m2['signature']));
        $this->assertHttpError(422, fn () => $chat->rotate($bob['id'], $cid, 3, $app->entropy()->draw($bob['id'])['draw_id'], self::seal($k2, [$alice, $bob, $carol])));
        $this->assertHttpError(409, fn () => $app->mls()->migrate($bob['id'], $bDev['device_id'], $cid, 3, bin2hex(random_bytes(16)), self::blob(), []));
        $sent = $app->mls()->send($bob['id'], $bDev['device_id'], $cid, 3, self::blob());
        self::assertSame(4, $sent['message']['version']);
        self::assertSame(3, $sent['message']['epoch']);

        // A later commit continues the numbering.
        self::assertSame(4, $app->mls()->commit($carol['id'], $cDev['device_id'], $cid, 3, self::blob(), [], [], [])['conversation']['current_epoch']);
    }

    public function testOnlyMembersCanMigrate(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $mallory = $this->makeUser('mallory');
        $key = Protocol::mixKey(null);
        $cid = $app->chat()->create($alice['id'], 'direct', [$bob['username']], null, $app->entropy()->draw($alice['id'])['draw_id'], self::seal($key, [$alice, $bob]))['conversation']['id'];
        $mDev = $this->addDevice($mallory);
        $bDev = $this->addDevice($bob);

        $this->assertHttpError(404, fn () => $app->mls()->migrate($mallory['id'], $mDev['device_id'], $cid, 1, bin2hex(random_bytes(16)), self::blob(), [(string) $bDev['row'] => self::blob()]));
        self::assertSame('v3', $app->chat()->conversation($alice['id'], $cid)['protocol']);
    }
    public function testMlsConversationCanBeReKeyedOntoAFreshGroup(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $aDev = $this->addDevice($alice);
        $bDev = $this->addDevice($bob);
        $bDev2 = $this->addDevice($bob);
        $old = bin2hex(random_bytes(16));
        $cid = $app->mls()->create($alice['id'], $aDev['device_id'], 'direct', [$bob['username']], null, $old, self::blob(), [(string) $bDev['row'] => self::blob(), (string) $bDev2['row'] => self::blob()])['conversation']['id'];
        $app->mls()->send($alice['id'], $aDev['device_id'], $cid, 1, self::blob());

        // Same group again is not a re-key; a stale epoch is refused; Bob must keep a device.
        $this->assertHttpError(409, fn () => $app->mls()->migrate($alice['id'], $aDev['device_id'], $cid, 1, $old, self::blob(), [(string) $bDev['row'] => self::blob()]));
        $new = bin2hex(random_bytes(16));
        $this->assertHttpError(409, fn () => $app->mls()->migrate($alice['id'], $aDev['device_id'], $cid, 0, $new, self::blob(), [(string) $bDev['row'] => self::blob()]));
        $this->assertHttpError(409, fn () => $app->mls()->migrate($alice['id'], $aDev['device_id'], $cid, 1, $new, self::blob(), []), 'bob');

        // Only one of Bob's devices gets a Welcome: the other leaves the tree.
        $r = $app->mls()->migrate($alice['id'], $aDev['device_id'], $cid, 1, $new, self::blob(), [(string) $bDev['row'] => self::blob()]);
        $c = $r['conversation'];
        self::assertSame('mls', $c['protocol']);
        self::assertSame(0, $c['v3_epochs']);
        self::assertSame(2, $c['current_epoch']);
        self::assertSame($new, $c['group_id'], 'the conversation now names the new group');
        self::assertEqualsCanonicalizing([$aDev['row'], $bDev['row']], array_column($c['devices'], 'id'));
        self::assertCount(1, $app->mls()->welcomes($bob['id'], $bDev['device_id']));
        self::assertCount(0, $app->mls()->welcomes($bob['id'], $bDev2['device_id']));

        // Traffic continues in the new epoch and a later commit keeps the new group id.
        self::assertSame(2, $app->mls()->send($bob['id'], $bDev['device_id'], $cid, 2, self::blob())['message']['epoch']);
        $after = $app->mls()->commit($bob['id'], $bDev['device_id'], $cid, 2, self::blob(), [], [], [])['conversation'];
        self::assertSame(3, $after['current_epoch']);
        self::assertSame($new, $after['group_id']);
    }

    public function testTheConversationUidIsStoredReturnedAndKeptAcrossARekey(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $aDev = $this->addDevice($alice);
        $bDev = $this->addDevice($bob);
        $uid = bin2hex(random_bytes(16));

        // Malformed uids are refused before anything is stored.
        foreach (['abc', strtoupper($uid), $uid . '00'] as $bad) {
            $this->assertHttpError(422, fn () => $app->mls()->create($alice['id'], $aDev['device_id'], 'direct', [$bob['username']], null, bin2hex(random_bytes(16)), self::blob(), [(string) $bDev['row'] => self::blob()], null, false, $bad));
        }

        $c = $app->mls()->create($alice['id'], $aDev['device_id'], 'direct', [$bob['username']], null, bin2hex(random_bytes(16)), self::blob(), [(string) $bDev['row'] => self::blob()], null, false, $uid)['conversation'];
        self::assertSame($uid, $c['conversation_uid']);
        self::assertSame($uid, $app->chat()->conversation($bob['id'], $c['id'])['conversation_uid'], 'every member sees it');
        // The Welcome carries it, so the joining device can check the group before using it.
        $welcome = $app->mls()->welcomes($bob['id'], $bDev['device_id'])[0];
        self::assertSame($uid, $welcome['conversation_uid']);
        self::assertNull($welcome['origin_host']);

        // A uid names one conversation.
        $carol = $this->makeUser('carol');
        $cDev = $this->addDevice($carol);
        $this->assertHttpError(409, fn () => $app->mls()->create($alice['id'], $aDev['device_id'], 'direct', [$carol['username']], null, bin2hex(random_bytes(16)), self::blob(), [(string) $cDev['row'] => self::blob()], null, false, $uid));

        // A re-key keeps the uid: another one is refused, the same one (or none) is fine.
        $new = bin2hex(random_bytes(16));
        $this->assertHttpError(422, fn () => $app->mls()->migrate($alice['id'], $aDev['device_id'], $c['id'], 1, $new, self::blob(), [(string) $bDev['row'] => self::blob()], bin2hex(random_bytes(16))));
        $after = $app->mls()->migrate($alice['id'], $aDev['device_id'], $c['id'], 1, $new, self::blob(), [(string) $bDev['row'] => self::blob()], $uid)['conversation'];
        self::assertSame($new, $after['group_id']);
        self::assertSame($uid, $after['conversation_uid']);
    }

    public function testAConversationFromBeforeUidsTakesOneWhenItMovesToABoundGroup(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $aDev = $this->addDevice($alice);
        $bDev = $this->addDevice($bob);

        // An older client sends no uid: the conversation has none.
        $c = $app->mls()->create($alice['id'], $aDev['device_id'], 'direct', [$bob['username']], null, bin2hex(random_bytes(16)), self::blob(), [(string) $bDev['row'] => self::blob()])['conversation'];
        self::assertNull($c['conversation_uid']);

        // Its uid cannot be one another conversation has.
        $taken = bin2hex(random_bytes(16));
        $carol = $this->makeUser('carol');
        $cDev = $this->addDevice($carol);
        $app->mls()->create($alice['id'], $aDev['device_id'], 'direct', [$carol['username']], null, bin2hex(random_bytes(16)), self::blob(), [(string) $cDev['row'] => self::blob()], null, false, $taken);
        $this->assertHttpError(409, fn () => $app->mls()->migrate($alice['id'], $aDev['device_id'], $c['id'], 1, bin2hex(random_bytes(16)), self::blob(), [(string) $bDev['row'] => self::blob()], $taken));

        // A re-key onto a bound group gives it the uid, and from then on it stays.
        $uid = bin2hex(random_bytes(16));
        $moved = $app->mls()->migrate($alice['id'], $aDev['device_id'], $c['id'], 1, bin2hex(random_bytes(16)), self::blob(), [(string) $bDev['row'] => self::blob()], $uid)['conversation'];
        self::assertSame($uid, $moved['conversation_uid']);
        $this->assertHttpError(422, fn () => $app->mls()->migrate($bob['id'], $bDev['device_id'], $c['id'], 2, bin2hex(random_bytes(16)), self::blob(), [(string) $aDev['row'] => self::blob()], bin2hex(random_bytes(16))));
        $kept = $app->mls()->migrate($bob['id'], $bDev['device_id'], $c['id'], 2, bin2hex(random_bytes(16)), self::blob(), [(string) $aDev['row'] => self::blob()])['conversation'];
        self::assertSame($uid, $kept['conversation_uid'], 'a re-key without a uid does not clear it');
    }
}
