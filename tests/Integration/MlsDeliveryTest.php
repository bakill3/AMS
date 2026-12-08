<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\App;
use Deost\Ams\Http\HttpError;
use Deost\Ams\Mls\DeliveryService;
use Deost\Ams\Mls\SealPolicy;

/**
 * The server never opens an MLS blob, so these tests feed it opaque bytes and
 * check the rules it does enforce: device bindings, one-time key packages,
 * epoch ordering and membership. The real ratchets run in core/tests and in the
 * browser e2e.
 */
final class MlsDeliveryTest extends IntegrationTestCase
{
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
        $d = $this->registerMlsDevice($alice);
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
        $bobDev = $this->registerMlsDevice($bob);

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
        $aDev = $this->registerMlsDevice($alice);
        $bDev = $this->registerMlsDevice($bob);
        $cDev = $this->registerMlsDevice($carol);
        $mDev = $this->registerMlsDevice($mallory);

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

    public function testSealedSendsProveMembershipWithoutNamingTheSender(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $carol = $this->makeUser('carol');
        $mallory = $this->makeUser('mallory');
        $aDev = $this->registerMlsDevice($alice);
        $bDev = $this->registerMlsDevice($bob);
        $cDev = $this->registerMlsDevice($carol);
        $created = $app->mls()->create($alice['id'], $aDev['device_id'], 'group', [$bob['username']], 'Quiet room', bin2hex(random_bytes(16)), self::blob(), [(string) $bDev['row'] => self::blob(200)]);
        $cid = $created['conversation']['id'];
        $app->mls()->ackWelcome($bob['id'], $bDev['device_id'], $cid);
        self::assertFalse($created['conversation']['sealed'], 'no delivery key until a member registers one');

        // Nobody has registered a key: a probe learns nothing, whatever it sends.
        $this->assertHttpError(404, fn () => $app->mls()->sendSealed($cid, 1, self::blob(), base64_encode(random_bytes(32))));

        // Bob reaches the epoch first and registers. Alice derives the same bytes, so her
        // registration is a no-op. Bob added a key already, so he cannot add a second one
        // (testOneMembersBogusDeliveryKeyDoesNotBlockTheOthers covers a wrong first key).
        $key = random_bytes(32);
        self::assertSame(['epoch' => 1, 'sealed' => true], $app->mls()->registerDeliveryKey($bob['id'], $cid, 1, base64_encode($key)));
        self::assertTrue($app->mls()->registerDeliveryKey($alice['id'], $cid, 1, base64_encode($key))['sealed']);
        $this->assertHttpError(409, fn () => $app->mls()->registerDeliveryKey($bob['id'], $cid, 1, base64_encode(random_bytes(32))), 'a second key from the same account');
        $this->assertHttpError(409, fn () => $app->mls()->registerDeliveryKey($alice['id'], $cid, 2, base64_encode($key)), 'an epoch the group is not at');
        $this->assertHttpError(422, fn () => $app->mls()->registerDeliveryKey($alice['id'], $cid, 1, base64_encode('short')));
        $this->assertHttpError(404, fn () => $app->mls()->registerDeliveryKey($mallory['id'], $cid, 1, base64_encode($key)), 'an outsider');
        self::assertTrue($app->chat()->conversation($bob['id'], $cid)['sealed']);

        // The tag covers group, epoch and the exact blob.
        $blob = self::blob();
        $tag = static fn (int $c, int $e, string $m) => base64_encode(sodium_crypto_auth(DeliveryService::sealedMessage($c, $e, $m), $key));
        $this->assertHttpError(403, fn () => $app->mls()->sendSealed($cid, 1, $blob, base64_encode(random_bytes(32))), 'random tag');
        $this->assertHttpError(403, fn () => $app->mls()->sendSealed($cid, 1, $blob, $tag($cid, 1, self::blob())), 'tag over another blob');
        $this->assertHttpError(403, fn () => $app->mls()->sendSealed($cid, 1, $blob, $tag($cid + 1, 1, $blob)), 'tag for another group');
        $this->assertHttpError(404, fn () => $app->mls()->sendSealed($cid, 2, $blob, $tag($cid, 2, $blob)), 'an epoch with no key');

        // The admission hook (the per-group rate limit) runs only after the tag verifies,
        // so forged posts from strangers cannot use up a group's allowance.
        $admitted = 0;
        $admit = static function () use (&$admitted): void { $admitted++; };
        $this->assertHttpError(403, fn () => $app->mls()->sendSealed($cid, 1, $blob, base64_encode(random_bytes(32)), $admit), 'random tag, with a hook');
        self::assertSame(0, $admitted, 'a forged tag never reaches the per-group limit');

        $sent = $app->mls()->sendSealed($cid, 1, $blob, $tag($cid, 1, $blob), $admit)['message'];
        self::assertSame(1, $admitted, 'a valid post is counted once');
        self::assertNull($sent['sender_id']);
        self::assertNull($sent['device_id']);
        self::assertSame($tag($cid, 1, $blob), $sent['sealed_tag']);
        self::assertSame(4, $sent['version']);
        self::assertSame('message', $sent['kind']);
        $this->assertHttpError(409, fn () => $app->mls()->sendSealed($cid, 1, $blob, $tag($cid, 1, $blob)), 'the same blob again');

        // Members read it like any other row, and it counts as unread for everyone,
        // because the server cannot tell whose it is.
        $history = $app->chat()->history($alice['id'], $cid, null, null);
        $rows = array_values(array_filter($history['messages'], static fn (array $m) => $m['kind'] === 'message'));
        self::assertCount(1, $rows);
        self::assertNull($rows[0]['sender_id']);
        self::assertSame(1, $app->chat()->conversation($alice['id'], $cid)['unread']);
        self::assertSame(2, $app->chat()->conversation($bob['id'], $cid)['unread'], 'the creation commit and the sealed message');

        // A new epoch starts without a key; the old key's tags no longer deliver.
        $app->mls()->commit($alice['id'], $aDev['device_id'], $cid, 1, self::blob(), [(string) $cDev['row'] => self::blob()], [$carol['username']], []);
        self::assertFalse($app->chat()->conversation($alice['id'], $cid)['sealed']);
        $other = self::blob();
        $this->assertHttpError(409, fn () => $app->mls()->sendSealed($cid, 1, $other, $tag($cid, 1, $other)), 'the group moved on');
        $this->assertHttpError(404, fn () => $app->mls()->sendSealed($cid, 2, $other, $tag($cid, 2, $other)), 'no key for the new epoch yet');
    }

    /**
     * The per-group limit is charged only for a post the group would store. A removed
     * member keeps the old epoch's delivery key and could replay or post under it; none
     * of that may use up the allowance of the members who are still there.
     */
    public function testSealedPostsTheServerWouldRefuseAreNotCharged(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $carol = $this->makeUser('carol');
        $aDev = $this->registerMlsDevice($alice);
        $bDev = $this->registerMlsDevice($bob);
        $cDev = $this->registerMlsDevice($carol);
        $cid = $app->mls()->create($alice['id'], $aDev['device_id'], 'group', [$bob['username']], 'Limits', bin2hex(random_bytes(16)), self::blob(), [(string) $bDev['row'] => self::blob(200)])['conversation']['id'];
        $old = random_bytes(32);
        $app->mls()->registerDeliveryKey($bob['id'], $cid, 1, base64_encode($old));
        $tag = static fn (string $key, int $e, string $m) => base64_encode(sodium_crypto_auth(DeliveryService::sealedMessage($cid, $e, $m), $key));
        $charged = 0;
        $admit = static function () use (&$charged): void { $charged++; };

        $blob = self::blob();
        $app->mls()->sendSealed($cid, 1, $blob, $tag($old, 1, $blob), $admit);
        self::assertSame(1, $charged);
        $this->assertHttpError(409, fn () => $app->mls()->sendSealed($cid, 1, $blob, $tag($old, 1, $blob), $admit), 'a replay');
        self::assertSame(1, $charged, 'a replay is refused before the limit');

        $app->pdo()->prepare('UPDATE conversations SET rotation_required = 1 WHERE id = ?')->execute([$cid]);
        $fresh = self::blob();
        $this->assertHttpError(409, fn () => $app->mls()->sendSealed($cid, 1, $fresh, $tag($old, 1, $fresh), $admit), 'rotation needed');
        self::assertSame(1, $charged, 'a group that must rotate first is refused before the limit');
        $app->pdo()->prepare('UPDATE conversations SET rotation_required = 0 WHERE id = ?')->execute([$cid]);

        // Bob is removed in the next epoch. The key he still holds is gone from the server.
        $app->mls()->commit($alice['id'], $aDev['device_id'], $cid, 1, self::blob(), [(string) $cDev['row'] => self::blob()], [$carol['username']], [$bob['username']]);
        self::assertSame([], $app->conversations()->deliveryKeys($cid, 1), 'past epochs keep no delivery keys');
        $new = random_bytes(32);
        $app->mls()->registerDeliveryKey($alice['id'], $cid, 2, base64_encode($new));

        $stale = self::blob();
        $this->assertHttpError(409, fn () => $app->mls()->sendSealed($cid, 1, $stale, $tag($old, 1, $stale), $admit), 'the old epoch');
        $this->assertHttpError(403, fn () => $app->mls()->sendSealed($cid, 2, $stale, $tag($old, 2, $stale), $admit), 'the old key for the new epoch');
        // Even a past epoch's key that is still stored (copied back by a migration) is never consulted.
        $app->conversations()->addDeliveryKey($cid, 1, $old, DeliveryService::MAX_DELIVERY_KEYS);
        $this->assertHttpError(409, fn () => $app->mls()->sendSealed($cid, 1, $stale, $tag($old, 1, $stale), $admit), 'the old epoch, key present');
        self::assertSame(1, $charged, 'nothing from the removed member reached the limit');

        $app->mls()->sendSealed($cid, 2, $stale, $tag($new, 2, $stale), $admit);
        self::assertSame(2, $charged, 'the remaining members still post');
    }

    /**
     * One account may add one delivery key per epoch, also when its requests overlap.
     * The overlap is made deterministic: while the first registration is inside its
     * INSERT, three more from the same account run to completion, as concurrent
     * requests from several sessions would.
     */
    public function testOverlappingRegistrationsFromOneAccountTakeOneSlot(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $mallory = $this->makeUser('mallory');
        $aDev = $this->registerMlsDevice($alice);
        $bob = $this->makeUser('bob');
        $mDev = $this->registerMlsDevice($mallory);
        $bDev = $this->registerMlsDevice($bob);
        $cid = $app->mls()->create($alice['id'], $aDev['device_id'], 'group', [$mallory['username'], $bob['username']], 'Race', bin2hex(random_bytes(16)), self::blob(), [(string) $mDev['row'] => self::blob(200), (string) $bDev['row'] => self::blob(200)])['conversation']['id'];
        $svc = new DeliveryService($app->devices(), $app->users(), $app->conversations(), $app->messages(), $app->transparency(), $app->events(), $app->chat(), limiter: $app->rateLimiter());

        $pending = [random_bytes(32), random_bytes(32), random_bytes(32)];
        $outcomes = [];
        InsertHookStatement::$onInsert = static function () use (&$pending, &$outcomes, $svc, $mallory, $cid): void {
            while (($next = array_shift($pending)) !== null) {
                try {
                    $svc->registerDeliveryKey($mallory['id'], $cid, 1, base64_encode($next));
                    $outcomes[] = 'accepted';
                } catch (HttpError $e) {
                    $outcomes[] = $e->status;
                }
            }
        };
        $app->pdo()->setAttribute(\PDO::ATTR_STATEMENT_CLASS, [InsertHookStatement::class]);
        try {
            $svc->registerDeliveryKey($mallory['id'], $cid, 1, base64_encode(random_bytes(32)));
        } finally {
            $app->pdo()->setAttribute(\PDO::ATTR_STATEMENT_CLASS, [\PDOStatement::class]);
            InsertHookStatement::$onInsert = null;
        }

        self::assertSame([409, 409, 409], $outcomes, 'the overlapping registrations are refused');
        self::assertCount(1, $app->conversations()->deliveryKeys($cid, 1));
        $key = random_bytes(32);
        self::assertTrue($svc->registerDeliveryKey($alice['id'], $cid, 1, base64_encode($key))['sealed'], 'room is left for the real key');
        // A registration that fails gives its slot back.
        for ($i = count($app->conversations()->deliveryKeys($cid, 1)); $i < DeliveryService::MAX_DELIVERY_KEYS; $i++) {
            $app->conversations()->addDeliveryKey($cid, 1, random_bytes(32), DeliveryService::MAX_DELIVERY_KEYS);
        }
        $this->assertHttpError(409, fn () => $svc->registerDeliveryKey($bob['id'], $cid, 1, base64_encode(random_bytes(32))), 'the epoch is full');
        self::assertTrue($svc->registerDeliveryKey($bob['id'], $cid, 1, base64_encode($key))['sealed'], 'the key already held still registers');
        self::assertSame(0, $app->rateLimiter()->count("dk:u{$bob['id']}:{$cid}:1"), 'neither cost bob his one new key');
    }

    public function testOneMembersBogusDeliveryKeyDoesNotBlockTheOthers(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $mallory = $this->makeUser('mallory');
        $aDev = $this->registerMlsDevice($alice);
        $bDev = $this->registerMlsDevice($bob);
        $mDev = $this->registerMlsDevice($mallory);
        $created = $app->mls()->create($alice['id'], $aDev['device_id'], 'group', [$bob['username'], $mallory['username']], 'Crowded', bin2hex(random_bytes(16)), self::blob(), [(string) $bDev['row'] => self::blob(200), (string) $mDev['row'] => self::blob(200)]);
        $cid = $created['conversation']['id'];

        // Mallory is a member and gets in first with bytes that are not the group's key.
        $bogus = random_bytes(32);
        self::assertTrue($app->mls()->registerDeliveryKey($mallory['id'], $cid, 1, base64_encode($bogus))['sealed']);
        self::assertTrue($app->mls()->registerDeliveryKey($mallory['id'], $cid, 1, base64_encode($bogus))['sealed'], 'saying the same again is fine');
        $this->assertHttpError(409, fn () => $app->mls()->registerDeliveryKey($mallory['id'], $cid, 1, base64_encode(random_bytes(32))), 'one key per account and epoch');

        // Bob still registers the key the group derives, and sealed posts under it verify.
        $key = random_bytes(32);
        self::assertTrue($app->mls()->registerDeliveryKey($bob['id'], $cid, 1, base64_encode($key))['sealed']);
        self::assertTrue($app->mls()->registerDeliveryKey($alice['id'], $cid, 1, base64_encode($key))['sealed']);
        $blob = self::blob();
        $sent = $app->mls()->sendSealed($cid, 1, $blob, base64_encode(sodium_crypto_auth(DeliveryService::sealedMessage($cid, 1, $blob), $key)))['message'];
        self::assertNull($sent['sender_id']);
        $this->assertHttpError(403, fn () => $app->mls()->sendSealed($cid, 1, self::blob(), base64_encode(random_bytes(32))), 'a random tag still fails');

        // Each epoch holds a bounded number of keys, so members cannot pile them up.
        $repo = $app->conversations();
        for ($i = count($repo->deliveryKeys($cid, 1)); $i < DeliveryService::MAX_DELIVERY_KEYS; $i++) {
            self::assertTrue($repo->addDeliveryKey($cid, 1, random_bytes(32), DeliveryService::MAX_DELIVERY_KEYS));
        }
        self::assertFalse($repo->addDeliveryKey($cid, 1, random_bytes(32), DeliveryService::MAX_DELIVERY_KEYS), 'full');
        self::assertTrue($repo->addDeliveryKey($cid, 1, $key, DeliveryService::MAX_DELIVERY_KEYS), 'a key already held is still accepted when full');
    }

    public function testRevokedDevicesCannotAct(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $aDev = $this->registerMlsDevice($alice);
        $bDev = $this->registerMlsDevice($bob);
        $old = $this->registerMlsDevice($alice, 'old phone');

        self::assertCount(2, $app->mls()->devicesOf($alice['id']));
        $app->mls()->revokeDevice($alice['id'], $old['device_id']);
        self::assertCount(1, $app->mls()->devicesOf($alice['id']));

        $this->assertHttpError(403, fn () => $app->mls()->publishKeyPackages($alice['id'], $old['device_id'], [self::blob()]));
        $this->assertHttpError(403, fn () => $app->mls()->create($alice['id'], $old['device_id'], 'direct', [$bob['username']], null, bin2hex(random_bytes(16)), self::blob(), [(string) $bDev['row'] => self::blob()]));
        $this->assertHttpError(404, fn () => $app->mls()->revokeDevice($bob['id'], $aDev['device_id']), "another account's device looks like no device");
    }

    public function testANewConversationIsCheckedInOrderBeforeAnythingIsStored(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $carol = $this->makeUser('carol');
        $aDev = $this->registerMlsDevice($alice);
        $bDev = $this->registerMlsDevice($bob);
        $taken = bin2hex(random_bytes(16));
        $app->mls()->create($alice['id'], $aDev['device_id'], 'group', [$carol['username']], 'Taken', bin2hex(random_bytes(16)), self::blob(), [], conversationUid: $taken);
        $welcome = [(string) $bDev['row'] => self::blob()];
        $refused = function (int $status, string $message, array $change) use ($app, $alice, $aDev, $bob, $welcome): void {
            $a = $change + ['kind' => 'group', 'usernames' => [$bob['username']], 'title' => 'Club', 'group_id' => bin2hex(random_bytes(16)), 'commit' => self::blob(), 'uid' => null];
            try {
                $app->mls()->create($alice['id'], $aDev['device_id'], $a['kind'], $a['usernames'], $a['title'], $a['group_id'], $a['commit'], $welcome, conversationUid: $a['uid']);
                self::fail("Expected HTTP {$status}: {$message}");
            } catch (HttpError $e) {
                self::assertSame([$status, $message], [$e->status, $e->getMessage()]);
            }
        };

        // Each case also breaks every later rule, so only the first check can be the one that answers.
        $refused(422, 'Unknown conversation kind.', ['kind' => 'channel', 'group_id' => 'XYZ', 'usernames' => []]);
        $refused(422, 'Malformed group id.', ['group_id' => 'XYZ', 'uid' => $taken, 'usernames' => []]);
        $refused(409, 'Another conversation already has that uid.', ['uid' => $taken, 'usernames' => []]);
        $refused(404, 'Some of those people do not exist.', ['usernames' => []]);
        $refused(404, 'Some of those people do not exist.', ['usernames' => [$bob['username'], 'nobody_here'], 'title' => '']);
        $refused(422, "You don't need to add yourself.", ['usernames' => [$alice['username']], 'kind' => 'direct', 'title' => '']);
        $refused(422, 'A direct conversation has exactly two people.', ['usernames' => [$bob['username'], $carol['username']], 'kind' => 'direct', 'commit' => '%%%']);
        $refused(422, 'Groups need a name of up to 64 characters.', ['title' => '   ', 'commit' => '%%%']);
        $refused(422, 'Groups need a name of up to 64 characters.', ['title' => str_repeat('a', 65)]);
        $refused(422, 'Malformed commit.', ['commit' => '%%%']);
        self::assertSame(1, count($app->conversations()->inbox($alice['id'])), 'only the conversation made on purpose exists');

        // A direct conversation that already exists is handed back instead of made twice.
        $direct = $app->mls()->create($alice['id'], $aDev['device_id'], 'direct', [$bob['username']], 'ignored', bin2hex(random_bytes(16)), self::blob(), $welcome);
        self::assertTrue($direct['created']);
        self::assertNull($direct['conversation']['title']);
        $again = $app->mls()->create($alice['id'], $aDev['device_id'], 'direct', [$bob['username']], null, bin2hex(random_bytes(16)), '%%%', []);
        self::assertFalse($again['created']);
        self::assertSame($direct['conversation']['id'], $again['conversation']['id']);
    }

    public function testACommitThatRemovesAMemberTellsThemTheyLeft(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $aDev = $this->registerMlsDevice($alice);
        $bDev = $this->registerMlsDevice($bob);
        $cid = $app->mls()->create($alice['id'], $aDev['device_id'], 'group', [$bob['username']], 'Club', bin2hex(random_bytes(16)), self::blob(), [(string) $bDev['row'] => self::blob()])['conversation']['id'];

        $aliceCursor = $app->events()->latestId($alice['id']);
        $bobCursor = $app->events()->latestId($bob['id']);
        $app->mls()->commit($alice['id'], $aDev['device_id'], $cid, 1, self::blob(), [], [], [$bob['username']]);

        self::assertSame(['message.created', 'conversation.updated'], array_column($app->events()->read($alice['id'], $aliceCursor, 100), 'type'));
        $toBob = $app->events()->read($bob['id'], $bobCursor, 100);
        self::assertSame(['message.created', 'conversation.updated', 'conversation.left'], array_column($toBob, 'type'), 'the removed member hears the commit, then that they left');
        self::assertSame(['conversation_id' => $cid], $toBob[2]['data']);
        self::assertSame([(int) $alice['id']], array_map('intval', $app->conversations()->memberIds($cid)));
        // The removed member's device is out of the tree with them.
        self::assertNotContains($bDev['row'], array_column($app->conversations()->devicesIn($cid), 'id'));
    }

    private static function delivery(App $app, SealPolicy $seals): DeliveryService
    {
        return new DeliveryService($app->devices(), $app->users(), $app->conversations(), $app->messages(), $app->transparency(), $app->events(), $app->chat(), seals: $seals);
    }

    public function testHistorySyncFollowsTheClassicalSealPolicy(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $laptop = $this->registerMlsDevice($alice);
        $phone = $this->registerMlsDevice($alice, 'phone');
        $bDev = $this->registerMlsDevice($bob);
        $cid = $app->mls()->create($alice['id'], $laptop['device_id'], 'direct', [$bob['username']], null, bin2hex(random_bytes(16)), self::blob(), [(string) $bDev['row'] => self::blob()])['conversation']['id'];

        // What the browser writes: the hybrid header, then X-Wing enc and ciphertext.
        $hybrid = base64_encode(SealPolicy::HYBRID_HISTORY_HEADER . random_bytes(1120 + 200));
        // What older clients wrote: a crypto_box_seal to the account box key.
        $classical = base64_encode(sodium_crypto_box_seal(random_bytes(200), $alice['box_public']));
        // Labelled as a backup, not history.
        $backup = base64_encode("AMS-PQ\x01\x02" . random_bytes(1320));

        $allow = self::delivery($app, SealPolicy::Allow);
        $allow->pushSync($alice['id'], $laptop['device_id'], $phone['row'], $cid, $hybrid);
        $allow->pushSync($alice['id'], $laptop['device_id'], $phone['row'], $cid, $classical);
        self::assertSame([$hybrid, $classical], array_column($allow->pullSync($alice['id'], $phone['device_id']), 'blob'));

        $refuse = self::delivery($app, SealPolicy::Refuse);
        $this->assertHttpError(422, fn () => $refuse->pushSync($alice['id'], $laptop['device_id'], $phone['row'], $cid, $classical));
        $this->assertHttpError(422, fn () => $refuse->pushSync($alice['id'], $laptop['device_id'], $phone['row'], $cid, $backup));
        $refuse->pushSync($alice['id'], $laptop['device_id'], $phone['row'], $cid, $hybrid);

        // A classical blob queued while the server still allowed them is dropped, not handed out.
        $allow->pushSync($alice['id'], $laptop['device_id'], $phone['row'], $cid, $classical);
        self::assertSame([$hybrid], array_column($refuse->pullSync($alice['id'], $phone['device_id']), 'blob'));
        self::assertSame([], $allow->pullSync($alice['id'], $phone['device_id']), 'each blob is handed out or dropped once');
        self::assertSame(SealPolicy::Refuse, $refuse->sealPolicy());
    }
}

/** Runs a hook after each INSERT of a delivery key, to interleave requests deterministically. */
final class InsertHookStatement extends \PDOStatement
{
    /** @var (\Closure(): void)|null */
    public static ?\Closure $onInsert = null;

    protected function __construct()
    {
    }

    public function execute(?array $params = null): bool
    {
        $ok = parent::execute($params);
        if (self::$onInsert !== null && str_starts_with($this->queryString, 'INSERT INTO conversation_delivery_keys')) {
            (self::$onInsert)();
        }

        return $ok;
    }
}
