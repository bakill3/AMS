<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\Http\HttpError;
use Deost\Ams\Mls\DeliveryService;
use Deost\Ams\Mls\RelayGate;

final class RelayGateTest extends IntegrationTestCase
{
    /** @return array{public: string, secret: string} */
    private static function replyKeys(): array
    {
        $pair = sodium_crypto_box_keypair();

        return ['public' => sodium_crypto_box_publickey($pair), 'secret' => sodium_crypto_box_secretkey($pair)];
    }

    /** @param array<string, mixed> $request */
    private static function sealTo(string $gatePublicKey, array $request): string
    {
        return base64_encode(sodium_crypto_box_seal(json_encode($request, JSON_THROW_ON_ERROR), $gatePublicKey));
    }

    /** @return array{status: int, body: array<string, mixed>} */
    private static function open(string $sealed, array $reply): array
    {
        $plain = sodium_crypto_box_seal_open(base64_decode($sealed), sodium_crypto_box_keypair_from_secretkey_and_publickey($reply['secret'], $reply['public']));
        self::assertNotFalse($plain, 'the answer opens with the reply key');

        return json_decode($plain, true, 512, JSON_THROW_ON_ERROR);
    }

    public function testTheGateKeyIsSignedByTheLogKeyAndListsSuggestedRelays(): void
    {
        $app = $this->appWithDatabase();
        $gate = new RelayGate(random_bytes(32), $app->transparency(), ['http://relay.test']);
        $info = $gate->describe();

        self::assertSame(['http://relay.test'], $info['relays']);
        self::assertSame(base64_encode($app->transparency()->publicKey()), $info['log_public_key']);
        self::assertTrue(sodium_crypto_sign_verify_detached(base64_decode($info['signature']), RelayGate::KEY_CONTEXT . base64_decode($info['public_key']), $app->transparency()->publicKey()));
        self::assertFalse(sodium_crypto_sign_verify_detached(base64_decode($info['signature']), RelayGate::KEY_CONTEXT . random_bytes(32), $app->transparency()->publicKey()));

        // Same seed, same key: browsers can pin it across restarts.
        $seed = random_bytes(32);
        self::assertSame((new RelayGate($seed, $app->transparency()))->describe()['public_key'], (new RelayGate($seed, $app->transparency()))->describe()['public_key']);
    }

    public function testOnlyWellFormedRequestsSealedToTheGateAreDispatched(): void
    {
        $app = $this->appWithDatabase();
        $gate = new RelayGate(random_bytes(32), $app->transparency());
        $pk = base64_decode($gate->describe()['public_key']);
        $reply = self::replyKeys();
        $never = static fn (string $path, array $body): array => throw new \LogicException('must not dispatch');

        $this->assertHttpError(400, fn () => $gate->handle('not base64!', $never), 'garbage');
        $this->assertHttpError(400, fn () => $gate->handle(base64_encode(random_bytes(120)), $never), 'random bytes');
        $this->assertHttpError(400, fn () => $gate->handle(self::sealTo(sodium_crypto_box_publickey(sodium_crypto_box_keypair()), ['path' => '/x', 'body' => [], 'reply_key' => base64_encode($reply['public'])]), $never), 'sealed to another key');
        $this->assertHttpError(422, fn () => $gate->handle(self::sealTo($pk, ['path' => '/x', 'body' => []]), $never), 'no reply key');
        $this->assertHttpError(422, fn () => $gate->handle(self::sealTo($pk, ['path' => '/x', 'body' => 'text', 'reply_key' => base64_encode($reply['public'])]), $never), 'body not an object');
        $this->assertHttpError(413, fn () => $gate->handle(str_repeat('A', RelayGate::MAX_SEALED_BYTES * 2), $never), 'too large');

        // A refused request still comes back sealed: the relay sees 200 either way.
        $sealed = $gate->handle(self::sealTo($pk, ['path' => '/api/mls/conversations/5/sealed', 'body' => ['epoch' => 1], 'reply_key' => base64_encode($reply['public'])]), static fn (string $path, array $body): array => throw new HttpError(403, 'nope'));
        self::assertSame(['status' => 403, 'body' => ['error' => 'nope']], self::open($sealed, $reply));

        // Only sealed-sender posts may be relayed.
        self::assertSame(42, RelayGate::conversationFor('/api/mls/conversations/42/sealed'));
        foreach (['/api/mls/conversations/42/messages', '/api/conversations/42/sealed', '/api/mls/conversations/x/sealed', '/api/relay/inbox'] as $path) {
            $this->assertHttpError(404, static fn () => RelayGate::conversationFor($path), $path);
        }
    }

    public function testASealedSenderPostTravelsThroughTheGateEndToEnd(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $aDev = $this->addDevice($alice);
        $bDev = $this->addDevice($bob);
        $cid = $app->mls()->create($alice['id'], $aDev['device_id'], 'direct', [$bob['username']], null, bin2hex(random_bytes(16)), base64_encode(random_bytes(80)), [(string) $bDev['row'] => base64_encode(random_bytes(200))])['conversation']['id'];
        $key = random_bytes(32);
        $app->mls()->registerDeliveryKey($bob['id'], $cid, 1, base64_encode($key));

        $gate = $app->relayGate();
        $pk = base64_decode($gate->describe()['public_key']);
        $reply = self::replyKeys();
        $blob = base64_encode(random_bytes(80));
        $body = ['epoch' => 1, 'message' => $blob, 'tag' => base64_encode(sodium_crypto_auth(DeliveryService::sealedMessage($cid, 1, $blob), $key))];
        $dispatch = static function (string $path, array $body) use ($app): array {
            $id = RelayGate::conversationFor($path);

            return ['status' => 201, 'body' => $app->mls()->sendSealed($id, (int) $body['epoch'], $body['message'], $body['tag'])];
        };

        $answer = self::open($gate->handle(self::sealTo($pk, ['path' => "/api/mls/conversations/{$cid}/sealed", 'body' => $body, 'reply_key' => base64_encode($reply['public'])]), $dispatch), $reply);
        self::assertSame(201, $answer['status']);
        self::assertNull($answer['body']['message']['sender_id'], 'the row names no sender');
        self::assertSame($blob, $answer['body']['message']['ciphertext']);

        // The same blob again is a replay, refused inside the sealed answer.
        $again = self::open($gate->handle(self::sealTo($pk, ['path' => "/api/mls/conversations/{$cid}/sealed", 'body' => $body, 'reply_key' => base64_encode($reply['public'])]), $dispatch), $reply);
        self::assertSame(409, $again['status']);
    }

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
}
