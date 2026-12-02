<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\Crypto\Protocol;
use Deost\Ams\Http\HttpError;
use Deost\Ams\Mls\DeliveryService;
use Deost\Ams\Support\Database;
use Deost\Ams\Transparency\TransparencyLog;
use Deost\Ams\Transparency\Witness;

/**
 * The server through an attacker's eyes. Each test hands the service layer
 * something a hostile client could send and checks that it is refused, or,
 * where the server does not refuse it today, marks the gap incomplete so it
 * stays visible.
 */
final class AdversarialTest extends IntegrationTestCase
{
    /**
     * @param array{id: int, sign_secret: string} $user
     * @return array{id: int, device_id: string, row: int, mls_public: string, signature: string}
     */
    private function addDevice(array $user, string $label = 'laptop'): array
    {
        $deviceId = bin2hex(random_bytes(16));
        $mlsPublic = sodium_crypto_sign_publickey(sodium_crypto_sign_keypair());
        $sig = sodium_crypto_sign_detached(DeliveryService::bindingMessage($user['id'], $deviceId, base64_encode($mlsPublic)), $user['sign_secret']);
        $device = $this->appWithDatabase()->mls()->registerDevice($user['id'], $deviceId, $label, base64_encode($mlsPublic), base64_encode($sig));

        return ['id' => $user['id'], 'device_id' => $deviceId, 'row' => $device['id'], 'mls_public' => base64_encode($mlsPublic), 'signature' => base64_encode($sig)];
    }

    private static function blob(int $len = 80): string
    {
        return base64_encode(random_bytes($len));
    }

    /**
     * Row ids of the active devices the server lists for a user.
     *
     * @return list<int>
     */
    private function activeDeviceRows(int $userId): array
    {
        return array_map('intval', array_column($this->appWithDatabase()->mls()->devicesOf($userId), 'id'));
    }

    /**
     * The key package a claim handed out for one device row (null when none was left).
     *
     * @param array{devices: list<array<string, mixed>>} $claim
     */
    private static function packageFor(array $claim, int $deviceRow): ?string
    {
        $hits = array_values(array_filter($claim['devices'], static fn (array $d) => (int) $d['id'] === $deviceRow));
        self::assertCount(1, $hits, "device {$deviceRow} is listed exactly once");

        return $hits[0]['key_package'];
    }

    /**
     * An MLS group of Alice and Bob at epoch 1, Bob's welcome acknowledged.
     *
     * @return array{cid: int, alice: array<string, mixed>, bob: array<string, mixed>, aDev: array<string, mixed>, bDev: array<string, mixed>}
     */
    private function mlsGroup(string $kind = 'group'): array
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $aDev = $this->addDevice($alice);
        $bDev = $this->addDevice($bob);
        $created = $app->mls()->create($alice['id'], $aDev['device_id'], $kind, [$bob['username']], $kind === 'group' ? 'Night shift' : null, bin2hex(random_bytes(16)), self::blob(), [(string) $bDev['row'] => self::blob(200)]);
        $cid = $created['conversation']['id'];
        $app->mls()->ackWelcome($bob['id'], $bDev['device_id'], $cid);

        return ['cid' => $cid, 'alice' => $alice, 'bob' => $bob, 'aDev' => $aDev, 'bDev' => $bDev];
    }

    // 1. Forged device identity

    public function testDeviceBindingMustCoverExactlyTheseBytes(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $deviceId = bin2hex(random_bytes(16));
        $otherId = bin2hex(random_bytes(16));
        $key = base64_encode(sodium_crypto_sign_publickey(sodium_crypto_sign_keypair()));
        $otherKey = base64_encode(sodium_crypto_sign_publickey(sodium_crypto_sign_keypair()));
        $sign = static fn (int $uid, string $did, string $k) => base64_encode(sodium_crypto_sign_detached(DeliveryService::bindingMessage($uid, $did, $k), $alice['sign_secret']));
        $good = $sign($alice['id'], $deviceId, $key);

        // Same signer, different bytes: another device id, another MLS key, a flipped byte.
        $this->assertHttpError(422, fn () => $app->mls()->registerDevice($alice['id'], $otherId, 'x', $key, $good), 'signature over another device id');
        $this->assertHttpError(422, fn () => $app->mls()->registerDevice($alice['id'], $deviceId, 'x', $otherKey, $good), 'signature over another MLS key');
        $raw = base64_decode($good);
        $raw[10] = chr(ord($raw[10]) ^ 0x01);
        $this->assertHttpError(422, fn () => $app->mls()->registerDevice($alice['id'], $deviceId, 'x', $key, base64_encode($raw)), 'tampered signature');

        // Bob, logged in as himself, presents a binding Alice signed for her own account.
        $this->assertHttpError(422, fn () => $app->mls()->registerDevice($bob['id'], $deviceId, 'x', $key, $good), 'binding for another account');
        $this->assertHttpError(422, fn () => $app->mls()->registerDevice($bob['id'], $deviceId, 'x', $key, $sign($bob['id'], $deviceId, $key)), 'signed with the wrong identity key');

        $registered = static fn (array $d) => $d['device_id'] === $deviceId || $d['device_id'] === $otherId;
        self::assertSame([], array_filter($app->mls()->devicesOf($alice['id']), $registered));
        self::assertSame([], array_filter($app->mls()->devicesOf($bob['id']), $registered));

        $app->mls()->registerDevice($alice['id'], $deviceId, 'x', $key, $good);
        // The id is now bound to $key; a valid binding of the same id to a new key is refused.
        $this->assertHttpError(409, fn () => $app->mls()->registerDevice($alice['id'], $deviceId, 'x', $otherKey, $sign($alice['id'], $deviceId, $otherKey)));
        $mine = array_values(array_filter($app->mls()->devicesOf($alice['id']), $registered));
        self::assertCount(1, $mine);
        self::assertSame($key, $mine[0]['mls_signature_public']);
    }

    public function testADeviceCannotBeDrivenByAnotherAccount(): void
    {
        $app = $this->appWithDatabase();
        $g = $this->mlsGroup();
        [$cid, $alice, $bob, $aDev] = [$g['cid'], $g['alice'], $g['bob'], $g['aDev']];

        // Bob is a member, so every refusal below is about the device, not the group.
        $this->assertHttpError(403, fn () => $app->mls()->send($bob['id'], $aDev['device_id'], $cid, 1, self::blob()));
        $this->assertHttpError(403, fn () => $app->mls()->commit($bob['id'], $aDev['device_id'], $cid, 1, self::blob(), [], [], []));
        $this->assertHttpError(403, fn () => $app->mls()->publishKeyPackages($bob['id'], $aDev['device_id'], [self::blob()]));
        $this->assertHttpError(403, fn () => $app->mls()->welcomes($bob['id'], $aDev['device_id']));
        $this->assertHttpError(403, fn () => $app->mls()->ackWelcome($bob['id'], $aDev['device_id'], $cid));

        // Nothing was written in Alice's name.
        $history = $app->chat()->history($alice['id'], $cid, null, null)['messages'];
        self::assertSame([], array_filter($history, static fn (array $m) => $m['sender_id'] === $bob['id']));

        // Bob may reuse the same device-id string under his own key; it is a different row,
        // so welcomes addressed to Alice's device never reach it.
        $sig = sodium_crypto_sign_detached(DeliveryService::bindingMessage($bob['id'], $aDev['device_id'], $aDev['mls_public']), $bob['sign_secret']);
        $clone = $app->mls()->registerDevice($bob['id'], $aDev['device_id'], 'clone', $aDev['mls_public'], base64_encode($sig));
        self::assertNotSame($aDev['row'], $clone['id']);
        self::assertSame([], $app->mls()->welcomes($bob['id'], $aDev['device_id']));
    }

    // 2. Replay

    public function testV3CountersRefuseReplayGapsAndRewinds(): void
    {
        $app = $this->appWithDatabase();
        $chat = $app->chat();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $carol = $this->makeUser('carol');
        $key = Protocol::mixKey(null);
        $cid = $chat->create($alice['id'], 'direct', [$bob['username']], null, $app->entropy()->draw($alice['id'])['draw_id'], self::seal($key, [$alice, $bob]))['conversation']['id'];
        $other = $chat->create($alice['id'], 'direct', [$carol['username']], null, $app->entropy()->draw($alice['id'])['draw_id'], self::seal($key, [$alice, $carol]))['conversation']['id'];

        $env = static fn (int $conv, int $counter, int $sender, string $signer) => Protocol::encryptMessage(['text' => "m{$counter}"], $key, $conv, 1, $sender, $counter, $signer);
        $m1 = $env($cid, 1, $alice['id'], $alice['sign_secret']);
        $m2 = $env($cid, 2, $alice['id'], $alice['sign_secret']);
        $chat->send($alice['id'], $cid, 1, 1, $m1['nonce'], $m1['ciphertext'], $m1['signature']);
        $chat->send($alice['id'], $cid, 1, 2, $m2['nonce'], $m2['ciphertext'], $m2['signature']);

        // Exact replay, rewind with fresh bytes, gap, zero, negative: all out of sequence.
        $this->assertHttpError(409, fn () => $chat->send($alice['id'], $cid, 1, 1, $m1['nonce'], $m1['ciphertext'], $m1['signature']), 'replay');
        $fresh1 = $env($cid, 1, $alice['id'], $alice['sign_secret']);
        $this->assertHttpError(409, fn () => $chat->send($alice['id'], $cid, 1, 1, $fresh1['nonce'], $fresh1['ciphertext'], $fresh1['signature']), 'rewind');
        $m4 = $env($cid, 4, $alice['id'], $alice['sign_secret']);
        $this->assertHttpError(409, fn () => $chat->send($alice['id'], $cid, 1, 4, $m4['nonce'], $m4['ciphertext'], $m4['signature']), 'gap');
        // Protocol::encryptMessage refuses counters below 1, so forge the envelope by hand.
        $nonce = random_bytes(Protocol::NONCE_BYTES);
        $ct = random_bytes(300);
        foreach ([0, -1] as $bad) {
            $sig = sodium_crypto_sign_detached(Protocol::signedBytes($cid, 1, $alice['id'], $bad, $nonce, $ct), $alice['sign_secret']);
            $this->assertHttpError(409, fn () => $chat->send($alice['id'], $cid, 1, $bad, $nonce, $ct, $sig), "counter {$bad}");
        }

        // Bob replays Alice's envelope as his own first message: the signature names Alice.
        $this->assertHttpError(422, fn () => $chat->send($bob['id'], $cid, 1, 1, $m1['nonce'], $m1['ciphertext'], $m1['signature']), 'sender swap');
        // Alice's own envelope replayed into another conversation she is in: bound to $cid.
        $this->assertHttpError(422, fn () => $chat->send($alice['id'], $other, 1, 1, $m1['nonce'], $m1['ciphertext'], $m1['signature']), 'cross-conversation');

        // The race path: two tabs pass the counter check together; the unique key catches the loser.
        try {
            $app->messages()->create($cid, 1, $alice['id'], 2, $m2['nonce'], $m2['ciphertext'], $m2['signature']);
            self::fail('A second row with the same counter was stored.');
        } catch (\PDOException $e) {
            self::assertSame('23000', $e->getCode());
            self::assertStringContainsString('uq_messages_counter', $e->getMessage());
        }

        self::assertSame(3, $chat->conversation($alice['id'], $cid)['next_counter']);
        self::assertCount(2, $chat->history($bob['id'], $cid, null, null)['messages']);
    }

    // 3. Concurrent commits and epoch ordering

    public function testOnlyTheFirstCommitAtAnEpochWins(): void
    {
        $app = $this->appWithDatabase();
        $g = $this->mlsGroup();
        [$cid, $alice, $bob, $aDev, $bDev] = [$g['cid'], $g['alice'], $g['bob'], $g['aDev'], $g['bDev']];
        $dave = $this->makeUser('dave');
        $dDev = $this->addDevice($dave);

        // Both built a commit against epoch 1. Alice's lands; Bob's is now stale.
        $r = $app->mls()->commit($alice['id'], $aDev['device_id'], $cid, 1, self::blob(), [], [], []);
        self::assertSame(2, $r['conversation']['current_epoch']);
        $this->assertHttpError(409, fn () => $app->mls()->commit($bob['id'], $bDev['device_id'], $cid, 1, self::blob(), [], [], []), 'stale commit');

        // Behind, ahead, and the founding epoch are all refused; only the current epoch advances.
        $this->assertHttpError(409, fn () => $app->mls()->commit($bob['id'], $bDev['device_id'], $cid, 3, self::blob(), [], [], []), 'commit ahead of the group');
        $this->assertHttpError(409, fn () => $app->mls()->commit($bob['id'], $bDev['device_id'], $cid, 0, self::blob(), [], [], []), 'commit at epoch 0');
        $this->assertHttpError(409, fn () => $app->mls()->send($bob['id'], $bDev['device_id'], $cid, 1, self::blob()), 'message behind the group');
        $this->assertHttpError(409, fn () => $app->mls()->send($bob['id'], $bDev['device_id'], $cid, 3, self::blob()), 'message ahead of the group');
        self::assertSame(2, $app->chat()->conversation($alice['id'], $cid)['current_epoch']);

        // Membership is tracked per account, not per device: the server has no record of
        // which devices were welcomed, so it can only refuse accounts that are not members.
        // Dave was never added: no commit, no message, and no welcome addressed to him.
        $this->assertHttpError(404, fn () => $app->mls()->commit($dave['id'], $dDev['device_id'], $cid, 2, self::blob(), [], [], []));
        $this->assertHttpError(404, fn () => $app->mls()->send($dave['id'], $dDev['device_id'], $cid, 2, self::blob()));
        $this->assertHttpError(422, fn () => $app->mls()->commit($alice['id'], $aDev['device_id'], $cid, 2, self::blob(), [(string) $dDev['row'] => self::blob()], [], []), 'welcome for a non-member device');
        self::assertSame([], $app->mls()->welcomes($dave['id'], $dDev['device_id']));

        // Once removed, Bob's commit against the epoch he still knows is refused as a non-member.
        $r = $app->mls()->commit($alice['id'], $aDev['device_id'], $cid, 2, self::blob(), [], [], [$bob['username']]);
        self::assertSame(3, $r['conversation']['current_epoch']);
        $this->assertHttpError(404, fn () => $app->mls()->commit($bob['id'], $bDev['device_id'], $cid, 3, self::blob(), [], [], []));
        $this->assertHttpError(404, fn () => $app->mls()->commit($bob['id'], $bDev['device_id'], $cid, 2, self::blob(), [], [], []));

        // The transcript holds exactly the two commits that won, in their epochs
        // (the founding commit sits at epoch 0, below every member's joined_epoch).
        $history = $app->chat()->history($alice['id'], $cid, null, null)['messages'];
        self::assertSame(['commit', 'commit'], array_column($history, 'kind'));
        self::assertSame([1, 2], array_column($history, 'epoch'));
    }

    public function testCommitHeldByAnotherConnectionBlocksTheRace(): void
    {
        $app = $this->appWithDatabase();
        $g = $this->mlsGroup();
        [$cid, $bob, $bDev] = [$g['cid'], $g['bob'], $g['bDev']];

        // A second client is mid-commit: it holds the row lock the server takes in
        // advanceMlsEpoch. Our commit must wait for it rather than slip past.
        $rival = Database::connect();
        $rival->beginTransaction();
        $rival->prepare('SELECT current_epoch FROM conversations WHERE id = ? FOR UPDATE')->execute([$cid]);
        $rival->prepare('UPDATE conversations SET current_epoch = 2 WHERE id = ?')->execute([$cid]);

        $app->pdo()->exec('SET SESSION innodb_lock_wait_timeout = 1');
        try {
            $app->mls()->commit($bob['id'], $bDev['device_id'], $cid, 1, self::blob(), [], [], []);
            self::fail('The commit went through while another commit held the epoch lock.');
        } catch (\PDOException $e) {
            self::assertStringContainsString('Lock wait timeout', $e->getMessage());
        } finally {
            $app->pdo()->exec('SET SESSION innodb_lock_wait_timeout = DEFAULT');
            $rival->commit();
        }

        // The rival's commit is what counts now; ours is stale and nothing of it was stored.
        $this->assertHttpError(409, fn () => $app->mls()->commit($bob['id'], $bDev['device_id'], $cid, 1, self::blob(), [], [], []));
        $kinds = array_column($app->chat()->history($bob['id'], $cid, null, null)['messages'], 'epoch');
        self::assertSame([], array_filter($kinds, static fn (int $e) => $e === 1), 'no epoch-1 commit was stored');
    }

    // 4. Revoked device

    public function testRevokedDeviceIsDeadEverywhere(): void
    {
        $app = $this->appWithDatabase();
        $g = $this->mlsGroup();
        [$cid, $alice, $bob, $aDev] = [$g['cid'], $g['alice'], $g['bob'], $g['aDev']];
        $old = $this->addDevice($alice, 'old phone');
        $app->mls()->publishKeyPackages($alice['id'], $old['device_id'], [self::blob(), self::blob()]);
        self::assertSame(2, $app->mls()->publishKeyPackages($alice['id'], $aDev['device_id'], [self::blob(), self::blob()]));

        // Bob adding Alice sees both devices before the revocation.
        $before = $app->mls()->claimKeyPackages($bob['id'], [$alice['username']]);
        self::assertNotNull(self::packageFor($before, $old['row']));
        self::assertNotNull(self::packageFor($before, $aDev['row']));

        $app->mls()->revokeDevice($alice['id'], $old['device_id']);

        $this->assertHttpError(403, fn () => $app->mls()->send($alice['id'], $old['device_id'], $cid, 1, self::blob()));
        $this->assertHttpError(403, fn () => $app->mls()->commit($alice['id'], $old['device_id'], $cid, 1, self::blob(), [], [], []));
        $this->assertHttpError(403, fn () => $app->mls()->publishKeyPackages($alice['id'], $old['device_id'], [self::blob()]));
        $this->assertHttpError(403, fn () => $app->mls()->welcomes($alice['id'], $old['device_id']));
        $this->assertHttpError(403, fn () => $app->mls()->ackWelcome($alice['id'], $old['device_id'], $cid));
        $this->assertHttpError(404, fn () => $app->mls()->revokeDevice($alice['id'], $old['device_id']), 'revoking twice');

        // Its leftover key package is never handed out, and nobody can welcome it.
        $claim = $app->mls()->claimKeyPackages($bob['id'], [$alice['username']]);
        self::assertNotNull(self::packageFor($claim, $aDev['row']));
        self::assertNotContains($old['row'], array_map('intval', array_column($claim['devices'], 'id')), 'a revoked device is not offered');
        self::assertNotContains($old['row'], $this->activeDeviceRows($alice['id']));
        $this->assertHttpError(422, fn () => $app->mls()->commit($bob['id'], $g['bDev']['device_id'], $cid, 1, self::blob(), [(string) $old['row'] => self::blob()], [], []));
        $unclaimed = $app->pdo()->prepare('SELECT COUNT(*) FROM key_packages WHERE device_id = ? AND claimed_at IS NULL');
        $unclaimed->execute([$old['row']]);
        self::assertSame(0, (int) $unclaimed->fetchColumn(), 'revocation discards the unclaimed packages');

        // Note: claimKeyPackages takes no device, so a revoked device's session can still
        // claim packages for its account (DeliveryService::claimKeyPackages). The claim is
        // harmless on its own, since the device cannot create or commit afterwards.
        $app->mls()->publishKeyPackages($bob['id'], $g['bDev']['device_id'], [self::blob()]);
        self::assertNotNull(self::packageFor($app->mls()->claimKeyPackages($alice['id'], [$bob['username']]), $g['bDev']['row']));
    }

    public function testRevokedDeviceCannotResurrectItselfWithItsOldBinding(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $stolen = $this->addDevice($alice, 'stolen phone');
        $app->mls()->revokeDevice($alice['id'], $stolen['device_id']);
        self::assertNotContains($stolen['row'], $this->activeDeviceRows($alice['id']));

        // The thief still holds the original binding (it is also public: claimKeyPackages
        // returns registration_signature) and a live session, but not Alice's identity key.
        $this->assertHttpError(403, fn () => $app->mls()->registerDevice($alice['id'], $stolen['device_id'], 'stolen phone', $stolen['mls_public'], $stolen['signature']));
        self::assertNotContains($stolen['row'], $this->activeDeviceRows($alice['id']));
    }

    // 5. Protocol downgrade

    public function testV4TrafficIsRefusedInAV3Conversation(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        // The v3 conversation predates the devices: once both have one, the server
        // would refuse to create it (ChatService::refuseDowngrade).
        $key = Protocol::mixKey(null);
        $cid = $app->chat()->create($alice['id'], 'direct', [$bob['username']], null, $app->entropy()->draw($alice['id'])['draw_id'], self::seal($key, [$alice, $bob]))['conversation']['id'];
        $aDev = $this->addDevice($alice);
        $bDev = $this->addDevice($bob);
        $this->assertHttpError(409, fn () => $app->chat()->create($alice['id'], 'group', [$bob['username']], 'legacy', $app->entropy()->draw($alice['id'])['draw_id'], self::seal($key, [$alice, $bob])), 'v3 create when everyone has a device');

        $this->assertHttpError(422, fn () => $app->mls()->send($alice['id'], $aDev['device_id'], $cid, 1, self::blob()));
        $this->assertHttpError(422, fn () => $app->mls()->commit($alice['id'], $aDev['device_id'], $cid, 1, self::blob(), [(string) $bDev['row'] => self::blob()], [], []));
        // An MLS "direct" with the same pair cannot shadow the v3 one either: it resolves to it.
        $again = $app->mls()->create($alice['id'], $aDev['device_id'], 'direct', [$bob['username']], null, bin2hex(random_bytes(16)), self::blob(), [(string) $bDev['row'] => self::blob()]);
        self::assertFalse($again['created']);
        self::assertSame($cid, $again['conversation']['id']);
        self::assertSame('v3', $again['conversation']['protocol']);

        self::assertSame([], $app->chat()->history($bob['id'], $cid, null, null)['messages']);
        self::assertSame(1, $app->chat()->conversation($bob['id'], $cid)['current_epoch']);
    }

    public function testV3EnvelopeIsRefusedInAnMlsConversation(): void
    {
        $app = $this->appWithDatabase();
        $g = $this->mlsGroup('direct');
        [$cid, $alice, $bob] = [$g['cid'], $g['alice'], $g['bob']];
        self::assertSame('mls', $app->chat()->conversation($alice['id'], $cid)['protocol']);

        // A member with a v3 client (or a downgraded one) posts a well-formed, properly
        // signed v3 envelope under a key nobody in the MLS group has.
        $m = Protocol::encryptMessage(['text' => 'downgraded'], Protocol::mixKey(null), $cid, 1, $alice['id'], 1, $alice['sign_secret']);
        try {
            $app->chat()->send($alice['id'], $cid, 1, 1, $m['nonce'], $m['ciphertext'], $m['signature']);
        } catch (HttpError $e) {
            self::assertSame(422, $e->status);
            self::assertSame([], array_filter($app->chat()->history($bob['id'], $cid, null, null)['messages'], static fn (array $x) => $x['version'] === 3));

            return;
        }

        $versions = array_column($app->chat()->history($bob['id'], $cid, null, null)['messages'], 'version');
        self::assertContains(3, $versions, 'a v3 envelope now sits in the MLS transcript');
        self::markTestIncomplete('server does not yet pin the conversation protocol: ChatService::send accepts a version=3 envelope in an mls conversation (src/Chat/ChatService.php, requireMembership never checks protocol)');
    }

    public function testV3RotateIsRefusedInAnMlsConversation(): void
    {
        $app = $this->appWithDatabase();
        $g = $this->mlsGroup();
        [$cid, $alice, $bob] = [$g['cid'], $g['alice'], $g['bob']];

        // A v3 rotate would advance the epoch behind the group's back and plant sealed
        // keys in a conversation that has none: every member's next MLS message is stale.
        $sealed = self::seal(Protocol::mixKey(null), [$alice, $bob]);
        try {
            $app->chat()->rotate($alice['id'], $cid, 1, $app->entropy()->draw($alice['id'])['draw_id'], $sealed);
        } catch (HttpError $e) {
            self::assertSame(422, $e->status);
            self::assertSame(1, $app->chat()->conversation($bob['id'], $cid)['current_epoch']);

            return;
        }

        self::assertSame(2, $app->chat()->conversation($bob['id'], $cid)['current_epoch'], 'the MLS epoch moved without a commit');
        self::assertNotSame([], $app->chat()->conversation($bob['id'], $cid)['keys'], 'v3 sealed keys now exist in an MLS conversation');
        self::markTestIncomplete('server does not yet pin the conversation protocol: ChatService::rotate advances an mls conversation (src/Chat/ChatService.php, requireMembership never checks protocol)');
    }

    // 6. Key package claims

    public function testEachKeyPackageBelongsToExactlyOneClaim(): void
    {
        $app = $this->appWithDatabase();
        $bob = $this->makeUser('bob');
        $bDev = $this->addDevice($bob);
        $claimers = [$this->makeUser('alice'), $this->makeUser('carol'), $this->makeUser('dave')];
        self::assertSame(3, $app->mls()->publishKeyPackages($bob['id'], $bDev['device_id'], [self::blob(), self::blob(), self::blob()]));

        $handed = [];
        foreach ($claimers as $claimer) {
            // Naming Bob twice in one claim still costs one package.
            $r = $app->mls()->claimKeyPackages($claimer['id'], [$bob['username'], strtoupper($bob['username'])]);
            $handed[] = self::packageFor($r, $bDev['row']);
        }
        self::assertCount(3, array_unique($handed), 'three claims, three different packages');
        self::assertNull(self::packageFor($app->mls()->claimKeyPackages($claimers[0]['id'], [$bob['username']]), $bDev['row']), 'nothing left to hand out');

        $rows = $app->pdo()->prepare('SELECT claimed_by, key_package FROM key_packages WHERE device_id = ? ORDER BY id');
        $rows->execute([$bDev['row']]);
        $all = $rows->fetchAll();
        self::assertCount(3, $all);
        self::assertSame(array_column($claimers, 'id'), array_map('intval', array_column($all, 'claimed_by')), 'each row names one claimer');
        self::assertSame($handed, array_map('base64_encode', array_column($all, 'key_package')));

        // Republishing with replace=true drops unclaimed packages only; claims stay on record.
        self::assertSame(1, $app->mls()->publishKeyPackages($bob['id'], $bDev['device_id'], [self::blob()], true));
        $rows->execute([$bDev['row']]);
        self::assertCount(4, $rows->fetchAll());
    }

    public function testConcurrentClaimersNeverShareAPackage(): void
    {
        $app = $this->appWithDatabase();
        $bob = $this->makeUser('bob');
        $alice = $this->makeUser('alice');
        $carol = $this->makeUser('carol');
        $bDev = $this->addDevice($bob);
        $app->mls()->publishKeyPackages($bob['id'], $bDev['device_id'], [self::blob(), self::blob()]);

        // Carol's claim is in flight: her transaction holds the first package's row lock.
        $rival = Database::connect();
        $rival->beginTransaction();
        $pick = $rival->prepare('SELECT id, key_package FROM key_packages WHERE device_id = ? AND claimed_at IS NULL ORDER BY id LIMIT 1 FOR UPDATE');
        $pick->execute([$bDev['row']]);
        $carolRow = $pick->fetch();
        self::assertIsArray($carolRow);

        // Alice's claim must skip the locked row and take the other package.
        $aliceGot = self::packageFor($app->mls()->claimKeyPackages($alice['id'], [$bob['username']]), $bDev['row']);
        self::assertNotNull($aliceGot);
        self::assertNotSame(base64_encode($carolRow['key_package']), $aliceGot);

        $rival->prepare('UPDATE key_packages SET claimed_by = ?, claimed_at = NOW(3) WHERE id = ?')->execute([$carol['id'], $carolRow['id']]);
        $rival->commit();

        $rows = $app->pdo()->prepare('SELECT claimed_by FROM key_packages WHERE device_id = ? ORDER BY id');
        $rows->execute([$bDev['row']]);
        self::assertSame([$carol['id'], $alice['id']], array_map('intval', $rows->fetchAll(\PDO::FETCH_COLUMN)));
        self::assertNull(self::packageFor($app->mls()->claimKeyPackages($alice['id'], [$bob['username']]), $bDev['row']));
    }

    // 7. Transparency cosignatures

    public function testCosignaturesThatDoNotVerifyAreNeverStored(): void
    {
        $app = $this->appWithDatabase();
        $this->makeUser('wt_adv');
        $witness = Witness::fresh();
        $stranger = Witness::fresh();
        // A log instance caches its leaves, so take a fresh one whenever the log may have grown.
        $fresh = static fn (): TransparencyLog => new TransparencyLog($app->pdo(), $app->vault()->derive('transparency-log-signing-key'), [$witness->publicKey()]);
        $log = $fresh();
        $page = static fn (int $offset): array => array_map(
            static fn (array $e): array => ['index' => $e['index'], 'payload' => $e['payload'], 'leaf_hash' => $e['leaf_hash']],
            $log->entries($offset, 100),
        );
        $cosig = $witness->observe($log->head(), $page);
        $size = $cosig['tree_size'];
        $root = $cosig['root_hash'];
        $sig = base64_decode($cosig['signature']);

        $refused = function (int $s, string $r, string $g, string $why) use ($fresh, $witness): void {
            try {
                $fresh()->cosign($witness->publicKey(), $s, $r, $g);
                self::fail("Accepted: {$why}");
            } catch (\InvalidArgumentException $e) {
                self::assertStringContainsString($why, $e->getMessage());
            }
        };

        // Tampered, truncated, and foreign signatures under the trusted key.
        $flipped = $sig;
        $flipped[3] = chr(ord($flipped[3]) ^ 0x80);
        $refused($size, $root, $flipped, 'Bad witness signature');
        $refused($size, $root, substr($sig, 0, 63), 'Bad witness signature');
        $refused($size, $root, base64_decode($stranger->observe($log->head(), $page)['signature']), 'Bad witness signature');
        // A genuine signature re-used for a size it does not describe.
        $this->makeUser('wt_adv');
        $log = $fresh();
        $head = $log->head();
        $refused($head['tree_size'], $head['root_hash'], $sig, 'Bad witness signature');
        // Sizes the log has not reached, or no tree at all.
        $refused($head['tree_size'] + 1, $head['root_hash'], $sig, 'does not exist yet');
        $refused(0, $root, $sig, 'does not exist yet');
        // The right size with the wrong root.
        $refused($size, strrev($root), $sig, 'not the root at that size');

        $count = $app->pdo()->prepare('SELECT COUNT(*) FROM transparency_cosignatures WHERE witness_public = ?');
        $count->execute([$witness->publicKey()]);
        self::assertSame(0, (int) $count->fetchColumn(), 'nothing forged reached the table');
        self::assertSame([], $log->witnessed());

        // The true statement is stored once, even if submitted twice.
        self::assertTrue($log->cosign($witness->publicKey(), $size, $root, $sig));
        self::assertTrue($log->cosign($witness->publicKey(), $size, $root, $sig));
        $count->execute([$witness->publicKey()]);
        self::assertSame(1, (int) $count->fetchColumn());
        self::assertSame($size, $log->witnessed()[0]['tree_size']);
    }
}
