<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\Crypto\Protocol;
use Deost\Ams\Http\HttpError;
use Deost\Ams\Repository\UserRepository;

/**
 * The server as an end-to-end relay: it must never be able to read, and must refuse
 * anything that is forged, replayed or addressed to the wrong people.
 */
final class ChatFlowTest extends IntegrationTestCase
{
    public function testZeroKnowledgeLogin(): void
    {
        $app = $this->appWithDatabase();
        $user = $this->makeUser('zk');

        $params = $app->accounts()->kdfParams($user['username']);
        $keys = Protocol::deriveKeys($user['password'], base64_decode($params['salt']), $params['ops'], $params['mem']);

        self::assertNotNull($app->accounts()->login($user['username'], base64_encode($keys['auth'])));
        self::assertNull($app->accounts()->login($user['username'], base64_encode(random_bytes(32))));

        $vault = $app->accounts()->vaultFor($user['id']);
        $identity = Protocol::openIdentity(base64_decode($vault['identity_ciphertext']), $keys['unlock'], Protocol::identityContext($user['username']));
        self::assertSame($user['box_secret'], $identity['box_secret']);

        $ghost = 'nobody_' . bin2hex(random_bytes(3));
        $decoy = $app->accounts()->kdfParams($ghost);
        self::assertSame(Protocol::SALT_BYTES, strlen(base64_decode($decoy['salt'])), 'Unknown users get a believable decoy salt.');
        self::assertSame($decoy, $app->accounts()->kdfParams($ghost), 'The decoy is stable, so probing twice reveals nothing.');
        self::assertNotSame($decoy['salt'], $app->accounts()->kdfParams($ghost . 'x')['salt']);
    }

    public function testEndToEndConversationLifecycle(): void
    {
        $app = $this->appWithDatabase();
        $chat = $app->chat();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $mallory = $this->makeUser('mallory');

        $key = Protocol::mixKey(null);
        $draw = $app->entropy()->draw($alice['id']);
        $created = $chat->create($alice['id'], 'direct', [$bob['username']], null, $draw['draw_id'], self::seal($key, [$alice, $bob]));
        self::assertTrue($created['created']);
        $cid = $created['conversation']['id'];

        // Bob can open the key sealed to him; the server only stores sealed blobs.
        $bobKeys = $chat->conversation($bob['id'], $cid)['keys'];
        self::assertSame($key, Protocol::openKey(base64_decode($bobKeys[0]['sealed_key']), $bob['box_public'], $bob['box_secret']));
        self::assertNull($app->entropy()->claim($draw['draw_id'], $alice['id']), 'The draw was consumed.');

        // A properly signed message is accepted and decrypts for Bob.
        $sealed = Protocol::encryptMessage(['text' => 'launch code 0000'], $key, $cid, 1, $alice['id'], 1, $alice['sign_secret']);
        $envelope = $chat->send($alice['id'], $cid, 1, 1, $sealed['nonce'], $sealed['ciphertext'], $sealed['signature']);
        $row = $app->pdo()->query('SELECT ciphertext FROM messages WHERE id = ' . (int) $envelope['id'])->fetchColumn();
        self::assertStringNotContainsString('launch code', $row);

        $history = $chat->history($bob['id'], $cid, null, null)['messages'];
        $last = end($history);
        self::assertSame('launch code 0000', Protocol::decryptMessage(base64_decode($last['nonce']), base64_decode($last['ciphertext']), $key, $cid, 1, $alice['id'], 1)['text']);

        // Forgery: Mallory cannot post as Alice, even with a valid ciphertext.
        $forged = Protocol::encryptMessage(['text' => 'send money'], $key, $cid, 1, $alice['id'], 2, $mallory['sign_secret']);
        $this->assertHttpError(422, fn () => $chat->send($alice['id'], $cid, 1, 2, $forged['nonce'], $forged['ciphertext'], $forged['signature']));

        // Replay into another epoch is rejected by the server.
        $this->assertHttpError(409, fn () => $chat->send($alice['id'], $cid, 2, 1, $sealed['nonce'], $sealed['ciphertext'], $sealed['signature']));

        // Same envelope again, same epoch: the counter is taken, so it is a replay.
        $this->assertHttpError(409, fn () => $chat->send($alice['id'], $cid, 1, 1, $sealed['nonce'], $sealed['ciphertext'], $sealed['signature']));
        // Skipping ahead is refused too; the next message must be #2.
        $third = Protocol::encryptMessage(['text' => 'three'], $key, $cid, 1, $alice['id'], 3, $alice['sign_secret']);
        $this->assertHttpError(409, fn () => $chat->send($alice['id'], $cid, 1, 3, $third['nonce'], $third['ciphertext'], $third['signature']));
        self::assertSame(2, $chat->conversation($alice['id'], $cid)['next_counter']);
        self::assertSame(1, $chat->conversation($bob['id'], $cid)['next_counter'], 'counters are per sender');

        // Outsiders see nothing.
        $this->assertHttpError(404, fn () => $chat->history($mallory['id'], $cid, null, null));
        $this->assertHttpError(404, fn () => $chat->send($mallory['id'], $cid, 1, 1, $sealed['nonce'], $sealed['ciphertext'], $sealed['signature']));

        // Keys must be sealed to exactly the members.
        $draw2 = $app->entropy()->draw($alice['id']);
        $this->assertHttpError(422, fn () => $chat->rotate($alice['id'], $cid, 1, $draw2['draw_id'], self::seal($key, [$alice, $bob, $mallory])));
    }

    public function testGroupsRotateKeysOnMembershipChanges(): void
    {
        $app = $this->appWithDatabase();
        $chat = $app->chat();
        [$alice, $bob, $carol, $dave] = [$this->makeUser('g_alice'), $this->makeUser('g_bob'), $this->makeUser('g_carol'), $this->makeUser('g_dave')];

        $k1 = Protocol::mixKey(null);
        $cid = $chat->create($alice['id'], 'group', [$bob['username'], $carol['username']], 'Storm Chasers', $app->entropy()->draw($alice['id'])['draw_id'], self::seal($k1, [$alice, $bob, $carol]))['conversation']['id'];
        $m1 = Protocol::encryptMessage(['text' => 'before dave'], $k1, $cid, 1, $alice['id'], 1, $alice['sign_secret']);
        $chat->send($alice['id'], $cid, 1, 1, $m1['nonce'], $m1['ciphertext'], $m1['signature']);

        // Adding Dave starts epoch 2; he gets no key for epoch 1 and no epoch-1 messages.
        $k2 = Protocol::mixKey(null);
        $conversation = $chat->rotate($alice['id'], $cid, 1, $app->entropy()->draw($alice['id'])['draw_id'], self::seal($k2, [$alice, $bob, $carol, $dave]), [$dave['username']]);
        self::assertSame(2, $conversation['current_epoch']);
        self::assertSame([2], array_column($chat->conversation($dave['id'], $cid)['keys'], 'epoch'));
        self::assertSame([], $chat->history($dave['id'], $cid, null, null)['messages']);

        // Stale epoch is refused once the key moved on.
        $this->assertHttpError(409, fn () => $chat->send($alice['id'], $cid, 1, 1, $m1['nonce'], $m1['ciphertext'], $m1['signature']));

        // Carol leaves: nobody may send until the key is rotated away from her.
        $chat->leave($carol['id'], $cid);
        $m2 = Protocol::encryptMessage(['text' => 'after carol'], $k2, $cid, 2, $bob['id'], 1, $bob['sign_secret']);
        $this->assertHttpError(409, fn () => $chat->send($bob['id'], $cid, 2, 1, $m2['nonce'], $m2['ciphertext'], $m2['signature']));

        $k3 = Protocol::mixKey(null);
        $this->assertHttpError(422, fn () => $chat->rotate($bob['id'], $cid, 2, $app->entropy()->draw($bob['id'])['draw_id'], self::seal($k3, [$alice, $bob, $carol, $dave])), 'cannot seal to the leaver');
        $chat->rotate($bob['id'], $cid, 2, $app->entropy()->draw($bob['id'])['draw_id'], self::seal($k3, [$alice, $bob, $dave]));
        $m3 = Protocol::encryptMessage(['text' => 'after carol'], $k3, $cid, 3, $bob['id'], 1, $bob['sign_secret']);
        $chat->send($bob['id'], $cid, 3, 1, $m3['nonce'], $m3['ciphertext'], $m3['signature']);

        $this->assertHttpError(404, fn () => $chat->history($carol['id'], $cid, null, null));
        self::assertSame([3], array_column($chat->history($dave['id'], $cid, null, null)['messages'], 'epoch'), 'Dave sees only what was sent after he joined.');
    }

    public function testEncryptedAttachmentsAreMembersOnly(): void
    {
        $app = $this->appWithDatabase();
        $chat = $app->chat();
        [$alice, $bob, $eve] = [$this->makeUser('a_alice'), $this->makeUser('a_bob'), $this->makeUser('a_eve')];
        $key = Protocol::mixKey(null);
        $cid = $chat->create($alice['id'], 'direct', [$bob['username']], null, $app->entropy()->draw($alice['id'])['draw_id'], self::seal($key, [$alice, $bob]))['conversation']['id'];

        $fileId = bin2hex(random_bytes(16));
        $nonce = random_bytes(24);
        $blob = $nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt('PNG bytes', "ams:file:v2:{$cid}:1:{$fileId}", $nonce, $key);
        $chat->uploadAttachment($alice['id'], $cid, $fileId, $blob);

        self::assertSame($blob, file_get_contents($chat->attachmentPath($bob['id'], $fileId)));
        $this->assertHttpError(404, fn () => $chat->attachmentPath($eve['id'], $fileId));
        $this->assertHttpError(409, fn () => $chat->uploadAttachment($alice['id'], $cid, $fileId, $blob));
        $this->assertHttpError(404, fn () => $chat->uploadAttachment($eve['id'], $cid, bin2hex(random_bytes(16)), $blob));
    }

    public function testRealtimeEventsCarryOnlyCiphertext(): void
    {
        $app = $this->appWithDatabase();
        [$a, $b] = [$this->makeUser('ev_a'), $this->makeUser('ev_b')];
        $cursor = $app->events()->latestId($b['id']);

        $key = Protocol::mixKey(null);
        $cid = $app->chat()->create($a['id'], 'direct', [$b['username']], null, $app->entropy()->draw($a['id'])['draw_id'], self::seal($key, [$a, $b]))['conversation']['id'];
        $s = Protocol::encryptMessage(['text' => 'top secret payload'], $key, $cid, 1, $a['id'], 1, $a['sign_secret']);
        $app->chat()->send($a['id'], $cid, 1, 1, $s['nonce'], $s['ciphertext'], $s['signature']);

        $events = $app->events()->read($b['id'], $cursor, 100);
        self::assertSame(['conversation.created', 'message.created'], array_column($events, 'type'));
        self::assertStringNotContainsString('top secret', json_encode($events, JSON_THROW_ON_ERROR));
        self::assertSame(base64_encode($s['ciphertext']), $events[1]['data']['message']['ciphertext']);
    }

    public function testContactDiscoveryAnswersByHashBucketNotByName(): void
    {
        $app = $this->appWithDatabase();
        $me = $this->makeUser('disc_me');
        $target = $this->makeUser('disc_target');
        $bucket = UserRepository::discoveryBucket($target['username']);

        // The database computes the same bucket the client and PHP do.
        $stored = $app->pdo()->query("SELECT discovery_bucket FROM users WHERE id = {$target['id']}")->fetchColumn();
        self::assertSame($bucket, (int) $stored);

        $found = $app->users()->discover($bucket, $me['id']);
        self::assertContains($target['username'], array_column($found, 'username'));
        self::assertNotContains($me['username'], array_column($found, 'username'), 'the caller is never in their own answer');
        foreach ($found as $u) {
            self::assertSame($bucket, UserRepository::discoveryBucket($u['username']), 'everyone returned is in the bucket asked for');
            self::assertArrayNotHasKey('online', $u, 'no presence for bystanders in the bucket');
        }

        // A bucket the target is not in does not contain them, whatever the name.
        $other = ($bucket + 1) % 256;
        self::assertNotContains($target['username'], array_column($app->users()->discover($other, $me['id']), 'username'));
    }
}
