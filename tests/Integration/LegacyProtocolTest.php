<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\App;
use Deost\Ams\Chat\ChatService;
use Deost\Ams\Chat\LegacyProtocol;
use Deost\Ams\Crypto\Protocol;
use Deost\Ams\Mls\DeliveryService;

/**
 * V3_CONVERSATIONS retires the classical-only v3 protocol in steps: first no new v3
 * conversations, then no new v3 messages. Existing history stays readable throughout.
 */
final class LegacyProtocolTest extends IntegrationTestCase
{
    private static function chat(App $app, LegacyProtocol $mode): ChatService
    {
        return new ChatService($app->users(), $app->conversations(), $app->messages(), $app->attachments(), $app->entropy(), $app->events(), $app->devices(), 500, 7 * 86400, $app->communityRepository(), $mode);
    }

    private function addDevice(array $user): void
    {
        $deviceId = bin2hex(random_bytes(16));
        $mlsPublic = sodium_crypto_sign_publickey(sodium_crypto_sign_keypair());
        $sig = sodium_crypto_sign_detached(DeliveryService::bindingMessage($user['id'], $deviceId, base64_encode($mlsPublic)), $user['sign_secret']);
        $this->appWithDatabase()->mls()->registerDevice($user['id'], $deviceId, 'laptop', base64_encode($mlsPublic), base64_encode($sig));
    }

    public function testNoNewRefusesCreationButExistingConversationsCarryOn(): void
    {
        $app = $this->appWithDatabase();
        [$alice, $bob, $carol] = [$this->makeUser('lp_alice'), $this->makeUser('lp_bob'), $this->makeUser('lp_carol')];
        $key = Protocol::mixKey(null);
        $cid = self::chat($app, LegacyProtocol::Allow)->create($alice['id'], 'direct', [$bob['username']], null, $app->entropy()->draw($alice['id'])['draw_id'], self::seal($key, [$alice, $bob]))['conversation']['id'];

        $chat = self::chat($app, LegacyProtocol::NoNew);
        $this->assertHttpError(409, fn () => $chat->create($alice['id'], 'group', [$bob['username'], $carol['username']], 'legacy', $app->entropy()->draw($alice['id'])['draw_id'], self::seal($key, [$alice, $bob, $carol])), 'new v3 group');
        // Asking for the direct conversation that already exists still finds it.
        $again = $chat->create($alice['id'], 'direct', [$bob['username']], null, $app->entropy()->draw($alice['id'])['draw_id'], self::seal($key, [$alice, $bob]));
        self::assertFalse($again['created']);
        self::assertSame($cid, $again['conversation']['id']);

        $m = Protocol::encryptMessage(['text' => 'still here'], $key, $cid, 1, $alice['id'], 1, $alice['sign_secret']);
        $chat->send($alice['id'], $cid, 1, 1, $m['nonce'], $m['ciphertext'], $m['signature']);
        self::assertCount(1, $chat->history($bob['id'], $cid, null, null)['messages']);
    }

    public function testReadOnlyRefusesMessagesAndRotationsButKeepsHistory(): void
    {
        $app = $this->appWithDatabase();
        [$alice, $bob] = [$this->makeUser('lr_alice'), $this->makeUser('lr_bob')];
        $key = Protocol::mixKey(null);
        $allow = self::chat($app, LegacyProtocol::Allow);
        $cid = $allow->create($alice['id'], 'direct', [$bob['username']], null, $app->entropy()->draw($alice['id'])['draw_id'], self::seal($key, [$alice, $bob]))['conversation']['id'];
        $m = Protocol::encryptMessage(['text' => 'before'], $key, $cid, 1, $alice['id'], 1, $alice['sign_secret']);
        $allow->send($alice['id'], $cid, 1, 1, $m['nonce'], $m['ciphertext'], $m['signature']);

        $chat = self::chat($app, LegacyProtocol::ReadOnly);
        $next = Protocol::encryptMessage(['text' => 'after'], $key, $cid, 1, $bob['id'], 1, $bob['sign_secret']);
        $this->assertHttpError(403, fn () => $chat->send($bob['id'], $cid, 1, 1, $next['nonce'], $next['ciphertext'], $next['signature']), 'v3 send');
        $this->assertHttpError(403, fn () => $chat->rotate($alice['id'], $cid, 1, $app->entropy()->draw($alice['id'])['draw_id'], self::seal(Protocol::mixKey(null), [$alice, $bob])), 'v3 rotation');
        $this->assertHttpError(409, fn () => $chat->create($alice['id'], 'group', [$bob['username']], 'legacy', $app->entropy()->draw($alice['id'])['draw_id'], self::seal($key, [$alice, $bob])), 'new v3 group');

        self::assertCount(1, $chat->history($bob['id'], $cid, null, null)['messages']);
        self::assertSame(1, $chat->conversation($bob['id'], $cid)['current_epoch']);
    }

    public function testCensusCountsWhatStillUsesV3(): void
    {
        $app = $this->appWithDatabase();
        $before = $app->conversations()->legacyCensus();
        [$alice, $bob, $carol] = [$this->makeUser('lc_alice'), $this->makeUser('lc_bob'), $this->makeUser('lc_carol')];
        $chat = self::chat($app, LegacyProtocol::Allow);
        $key = Protocol::mixKey(null);
        $chat->create($alice['id'], 'direct', [$bob['username']], null, $app->entropy()->draw($alice['id'])['draw_id'], self::seal($key, [$alice, $bob]));
        $chat->create($alice['id'], 'direct', [$carol['username']], null, $app->entropy()->draw($alice['id'])['draw_id'], self::seal($key, [$alice, $carol]));
        $this->addDevice($alice);
        $this->addDevice($bob);

        $after = $app->conversations()->legacyCensus();
        self::assertSame($before['v3'] + 2, $after['v3']);
        self::assertSame($before['ready'] + 1, $after['ready'], 'alice and bob both have devices');
        self::assertSame($before['waiting'] + 1, $after['waiting'], 'carol has none');
        self::assertSame($before['members_without_device'] + 1, $after['members_without_device']);
    }
}
