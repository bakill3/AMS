<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\Crypto\Protocol;
use Deost\Ams\Mls\DeliveryService;

/**
 * Sessions belong to devices (internal review #4). A session that registered or used a
 * device ends when that device is revoked; recovery ends every session of the account;
 * and adding devices, passkeys or a recovery code, or revoking a device, needs a password
 * or passkey proof from the last few minutes, not just a session.
 *
 * These tests go through the kernel, so routing, CSRF and the session checks all run.
 */
final class SessionBindingTest extends IntegrationTestCase
{
    /** @var array<string, string> username => auth key (base64), so each password is stretched once */
    private static array $authKeys = [];

    /** @var array<string, array<string, string>> device id => the body that registered it, as the browser keeps it */
    private static array $bodies = [];

    /** @param array{username: string, password: string} $user */
    private function authKey(array $user): string
    {
        if (!isset(self::$authKeys[$user['username']])) {
            $salt = base64_decode($this->appWithDatabase()->accounts()->kdfParams($user['username'])['salt'], true);
            self::assertNotFalse($salt);
            self::$authKeys[$user['username']] = base64_encode(Protocol::deriveKeys($user['password'], $salt)['auth']);
        }

        return self::$authKeys[$user['username']];
    }

    /** @param array{username: string, password: string} $user */
    private function signIn(array $user, ?KernelClient $client = null): KernelClient
    {
        $client ??= new KernelClient($this->appWithDatabase());
        $res = $client->post('/login', ['username' => $user['username'], 'auth_key' => $this->authKey($user)]);
        self::assertSame(200, $res['status'], json_encode($res['body'], JSON_THROW_ON_ERROR));

        return $client;
    }

    /**
     * What mls.js posts to register a device.
     *
     * @param array{id: int, sign_secret: string} $user
     * @return array<string, string>
     */
    private static function deviceBody(array $user, string $label = 'laptop'): array
    {
        $deviceId = bin2hex(random_bytes(16));
        $mlsPublic = base64_encode(sodium_crypto_sign_publickey(sodium_crypto_sign_keypair()));
        $signature = sodium_crypto_sign_detached(DeliveryService::bindingMessage($user['id'], $deviceId, $mlsPublic), $user['sign_secret']);

        return ['device_id' => $deviceId, 'label' => $label, 'mls_signature_public' => $mlsPublic, 'registration_signature' => base64_encode($signature)];
    }

    /**
     * @param array{id: int, sign_secret: string} $user
     * @return string the device id
     */
    private function registerDevice(KernelClient $client, array $user, string $label = 'laptop'): string
    {
        $body = self::deviceBody($user, $label);
        self::$bodies[$body['device_id']] = $body;
        $res = $client->post('/api/devices', $body);
        self::assertSame(201, $res['status'], json_encode($res['body'], JSON_THROW_ON_ERROR));

        return $body['device_id'];
    }

    /** Pretend the client last proved its password long ago. */
    private function ageAuthentication(KernelClient $client): void
    {
        $token = $client->session['sid'] ?? null;
        if (is_string($token)) {
            $this->appWithDatabase()->redis()->hSet('ams:auth:' . $token, 'auth_at', (string) (time() - 3600));
        }
    }

    public function testRevokingADeviceEndsTheSessionsBoundToIt(): void
    {
        $alice = $this->makeUser('alice');
        $laptop = $this->signIn($alice);
        $laptopDevice = $this->registerDevice($laptop, $alice, 'laptop');
        $thief = $laptop->copy();

        $phone = $this->signIn($alice);
        $this->registerDevice($phone, $alice, 'phone');

        self::assertTrue($thief->signedIn(), 'a copied session works until something ends it');
        self::assertSame(200, $phone->post("/api/devices/{$laptopDevice}/revoke")['status']);

        self::assertFalse($laptop->signedIn(), 'the session that registered the revoked device ended');
        self::assertFalse($thief->signedIn(), 'and so did every copy of it');
        self::assertTrue($phone->signedIn(), 'the session that revoked it stays');
    }

    public function testASessionThatUsesARestoredDeviceIsBoundToIt(): void
    {
        $alice = $this->makeUser('alice');
        $laptop = $this->signIn($alice);
        $device = $this->registerDevice($laptop, $alice);
        self::assertSame(303, $laptop->post('/logout')['status']);

        // Signing in again in the same browser restores the device from storage and
        // registers it again (mls.js), which binds the new session to it. Reading its
        // Welcomes is a GET and binds nothing.
        $this->signIn($alice, $laptop);
        self::assertSame(201, $laptop->post('/api/devices', self::$bodies[$device])['status']);
        self::assertSame(200, $laptop->get("/api/devices/{$device}/welcomes")['status']);

        $phone = $this->signIn($alice);
        self::assertSame(200, $phone->post("/api/devices/{$device}/revoke")['status']);
        self::assertFalse($laptop->signedIn());
    }

    /**
     * A conversation with Bob, so Alice's devices can hand each other history.
     *
     * @param array{id: int, username: string, sign_secret: string} $alice
     */
    private function conversationFor(array $alice, string $aliceDevice): int
    {
        $app = $this->appWithDatabase();
        $bob = $this->makeUser('bob');
        $bobDevice = bin2hex(random_bytes(16));
        $mlsPublic = base64_encode(sodium_crypto_sign_publickey(sodium_crypto_sign_keypair()));
        $signature = base64_encode(sodium_crypto_sign_detached(DeliveryService::bindingMessage($bob['id'], $bobDevice, $mlsPublic), $bob['sign_secret']));
        $row = $app->mls()->registerDevice($bob['id'], $bobDevice, 'bob', $mlsPublic, $signature)['id'];

        return $app->mls()->create($alice['id'], $aliceDevice, 'group', [$bob['username']], 'Notes', bin2hex(random_bytes(16)), base64_encode(random_bytes(64)), [(string) $row => base64_encode(random_bytes(64))])['conversation']['id'];
    }

    /** A history blob as a current browser seals it. */
    private static function syncBlob(): string
    {
        return base64_encode(\Deost\Ams\Mls\SealPolicy::HYBRID_HISTORY_HEADER . random_bytes(1400));
    }

    /**
     * Taking history blobs deletes them, so it is a POST behind the CSRF check; the GET
     * that did it could be fired by any page the user visited (review 2, finding 11).
     */
    public function testTakingHistoryIsAPostThatAnotherSiteCannotTrigger(): void
    {
        $alice = $this->makeUser('alice');
        $laptop = $this->signIn($alice);
        $laptopDevice = $this->registerDevice($laptop, $alice, 'laptop');
        $phone = $this->signIn($alice);
        $phoneDevice = $this->registerDevice($phone, $alice, 'phone');
        $phoneRow = (int) $this->appWithDatabase()->devices()->find($alice['id'], $phoneDevice)['id'];
        $cid = $this->conversationFor($alice, $laptopDevice);
        $blob = self::syncBlob();
        self::assertSame(201, $laptop->post("/api/devices/{$laptopDevice}/sync", ['to_device' => $phoneRow, 'conversation_id' => $cid, 'blob' => $blob])['status']);

        self::assertSame(405, $phone->get("/api/devices/{$phoneDevice}/sync")['status'], 'a GET takes nothing');
        $res = $phone->call('POST', "/api/devices/{$phoneDevice}/sync/take", [], csrf: false);
        self::assertSame(403, $res['status'], 'no CSRF token, nothing taken');

        $res = $phone->post("/api/devices/{$phoneDevice}/sync/take");
        self::assertSame(200, $res['status'], json_encode($res['body'], JSON_THROW_ON_ERROR));
        self::assertSame([$blob], array_column($res['body']['sync'], 'blob'));
        self::assertSame([], $phone->post("/api/devices/{$phoneDevice}/sync/take")['body']['sync'], 'each blob once');
    }

    /**
     * A session acts for the devices it registered or used with a fresh password proof,
     * not for every device of the account: a stolen cookie must not drain another
     * device's Welcomes or history, nor rename it by registering it again (review 2,
     * finding 12).
     */
    public function testASessionCannotActForAnotherOfTheAccountsDevices(): void
    {
        $alice = $this->makeUser('alice');
        $laptop = $this->signIn($alice);
        $laptopDevice = $this->registerDevice($laptop, $alice, 'laptop');
        $phone = $this->signIn($alice);
        $phoneDevice = $this->registerDevice($phone, $alice, 'phone');
        $phoneRow = (int) $this->appWithDatabase()->devices()->find($alice['id'], $phoneDevice)['id'];
        $cid = $this->conversationFor($alice, $laptopDevice);
        $blob = self::syncBlob();
        self::assertSame(201, $laptop->post("/api/devices/{$laptopDevice}/sync", ['to_device' => $phoneRow, 'conversation_id' => $cid, 'blob' => $blob])['status']);
        $thief = $laptop->copy();
        $this->ageAuthentication($thief);

        $res = $thief->post("/api/devices/{$phoneDevice}/welcomes/{$cid}/ack");
        self::assertSame(403, $res['status'], 'acking the phone\'s Welcome');
        self::assertTrue($res['body']['reauth'] ?? false, 'the owner can unlock it with the password');
        self::assertSame(403, $thief->post("/api/devices/{$phoneDevice}/sync/take")['status'], 'taking the phone\'s history');

        // Registering the phone again (its binding signature is public) neither renames it
        // nor ties the session to it.
        self::assertSame(201, $thief->post('/api/devices', ['label' => 'Your bank'] + self::$bodies[$phoneDevice])['status']);
        self::assertSame('phone', $this->appWithDatabase()->devices()->find($alice['id'], $phoneDevice)['label']);
        self::assertSame(403, $thief->post("/api/devices/{$phoneDevice}/sync/take")['status'], 'still not the phone\'s session');

        // Using it in a request does not tie the session to it either.
        $thief->post("/api/mls/conversations/{$cid}/messages", ['device_id' => $phoneDevice, 'epoch' => 1, 'message' => base64_encode(random_bytes(64))]);
        self::assertSame(403, $thief->post("/api/devices/{$phoneDevice}/welcomes/{$cid}/ack")['status']);

        // Its own device is fine, however old the password proof.
        self::assertSame(200, $thief->post("/api/devices/{$laptopDevice}/welcomes/{$cid}/ack")['status']);
        self::assertSame(200, $thief->post("/api/devices/{$laptopDevice}/sync/take")['status']);

        // The phone's own session takes its history.
        $res = $phone->post("/api/devices/{$phoneDevice}/sync/take");
        self::assertSame([$blob], array_column($res['body']['sync'], 'blob'));
        self::assertSame(200, $phone->post("/api/devices/{$phoneDevice}/welcomes/{$cid}/ack")['status']);

        // With the password just proved, re-registering may rename the device.
        self::assertSame(201, $phone->post('/api/devices', ['label' => 'work phone'] + self::$bodies[$phoneDevice])['status']);
        self::assertSame('work phone', $this->appWithDatabase()->devices()->find($alice['id'], $phoneDevice)['label']);
    }

    /** Signing in again on a browser that keeps its device: the browser registers it again and goes on as before. */
    public function testAReturningBrowserActsForItsRestoredDevice(): void
    {
        $alice = $this->makeUser('alice');
        $laptop = $this->signIn($alice);
        $device = $this->registerDevice($laptop, $alice);
        self::assertSame(303, $laptop->post('/logout')['status']);

        $this->signIn($alice, $laptop);
        self::assertSame(201, $laptop->post('/api/devices', self::$bodies[$device])['status']);
        $this->ageAuthentication($laptop);
        self::assertSame(200, $laptop->post("/api/devices/{$device}/sync/take")['status']);
        self::assertSame(200, $laptop->post("/api/devices/{$device}/welcomes/1/ack")['status']);
    }

    public function testASessionCannotBindToAnotherAccountsDevice(): void
    {
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $aliceLaptop = $this->signIn($alice);
        $device = $this->registerDevice($aliceLaptop, $alice);

        $bobLaptop = $this->signIn($bob);
        self::assertSame(403, $bobLaptop->get("/api/devices/{$device}/welcomes")['status'], 'not his device');
        self::assertSame(200, $aliceLaptop->post("/api/devices/{$device}/revoke")['status']);
        self::assertTrue($bobLaptop->signedIn());
    }

    public function testRevokingADeviceAlsoEndsSessionsWithNoDevice(): void
    {
        $alice = $this->makeUser('alice');
        $phone = $this->signIn($alice);
        $phoneDevice = $this->registerDevice($phone, $alice, 'phone');
        $laptop = $this->signIn($alice);
        $laptopDevice = $this->registerDevice($laptop, $alice, 'laptop');
        $noMls = $this->signIn($alice);

        self::assertSame(200, $phone->post("/api/devices/{$laptopDevice}/revoke")['status']);
        self::assertFalse($noMls->signedIn(), 'a session that never named a device cannot be told apart from the revoked one');
        self::assertTrue($phone->signedIn());

        // Revoking from the session bound to that very device keeps the acting session:
        // it has just proved the password.
        self::assertSame(200, $phone->post("/api/devices/{$phoneDevice}/revoke")['status']);
        self::assertTrue($phone->signedIn());
    }

    public function testRecoveryEndsEverySessionOfTheAccount(): void
    {
        $alice = $this->makeUser('alice');
        $laptop = $this->signIn($alice);
        $this->registerDevice($laptop, $alice);
        $thief = $laptop->copy();
        $phone = $this->signIn($alice);

        $recoveryAuth = random_bytes(32);
        $res = $laptop->post('/api/account/recovery', ['recovery_auth' => base64_encode($recoveryAuth), 'wrapped_identity' => base64_encode(random_bytes(24 + 32 + 64 + 16))]);
        self::assertSame(201, $res['status'], json_encode($res['body'], JSON_THROW_ON_ERROR));

        $rescuer = new KernelClient($this->appWithDatabase());
        $res = $rescuer->post('/recover/finish', [
            'username' => $alice['username'],
            'recovery_auth' => base64_encode($recoveryAuth),
            'auth_key' => base64_encode(random_bytes(32)),
            'kdf_salt' => base64_encode(random_bytes(Protocol::SALT_BYTES)),
            'kdf_ops' => Protocol::KDF_OPS,
            'kdf_mem' => Protocol::KDF_MEM,
            'identity_ciphertext' => base64_encode(random_bytes(24 + 32 + 64 + 16)),
        ]);
        self::assertSame(200, $res['status'], json_encode($res['body'], JSON_THROW_ON_ERROR));

        self::assertFalse($laptop->signedIn(), 'recovery ends the sessions that existed before it');
        self::assertFalse($thief->signedIn());
        self::assertFalse($phone->signedIn());
        self::assertTrue($rescuer->signedIn(), 'the recovering session is signed in');
    }

    public function testAccountChangesNeedARecentPasswordOrPasskey(): void
    {
        $alice = $this->makeUser('alice');
        $laptop = $this->signIn($alice);
        $device = $this->registerDevice($laptop, $alice, 'first device, right after sign-in');
        $this->ageAuthentication($laptop);

        $refused = [
            'new device' => $laptop->post('/api/devices', self::deviceBody($alice, 'thief')),
            'revoke a device' => $laptop->post("/api/devices/{$device}/revoke"),
            'set a recovery code' => $laptop->post('/api/account/recovery', ['recovery_auth' => base64_encode(random_bytes(32)), 'wrapped_identity' => base64_encode(random_bytes(24 + 32 + 64 + 16))]),
            'remove the recovery code' => $laptop->post('/api/account/recovery/delete'),
            'start adding a passkey' => $laptop->post('/api/passkeys/options'),
            'add a passkey' => $laptop->post('/api/passkeys', ['client_data_json' => 'x', 'attestation_object' => 'x']),
            'remove a passkey' => $laptop->post('/api/passkeys/1/delete'),
        ];
        foreach ($refused as $what => $res) {
            self::assertSame(403, $res['status'], "{$what}: " . json_encode($res['body'], JSON_THROW_ON_ERROR));
            self::assertTrue($res['body']['reauth'] ?? false, "{$what} asks the client to confirm the password");
        }

        // Re-registering the device this browser already has is not an account change.
        self::assertTrue($laptop->signedIn());

        $wrong = $laptop->post('/api/reauth', ['auth_key' => base64_encode(random_bytes(32))]);
        self::assertSame(422, $wrong['status']);
        self::assertSame(200, $laptop->post('/api/reauth', ['auth_key' => $this->authKey($alice)])['status']);

        $this->registerDevice($laptop, $alice, 'extra tab, after unlocking');
        $res = $laptop->post('/api/account/recovery/delete');
        self::assertSame(200, $res['status'], json_encode($res['body'], JSON_THROW_ON_ERROR));
    }

    public function testReauthenticationIsThrottledLikeSignIn(): void
    {
        $alice = $this->makeUser('alice');
        $laptop = $this->signIn($alice);
        $statuses = [];
        for ($i = 0; $i < 12; $i++) {
            $statuses[] = $laptop->post('/api/reauth', ['auth_key' => base64_encode(random_bytes(32))])['status'];
        }
        self::assertContains(429, $statuses, 'guessing the password through re-authentication is limited');
    }

    public function testSigningInAgainEndsThePreviousSessionOfThatBrowser(): void
    {
        $alice = $this->makeUser('alice');
        $laptop = $this->signIn($alice);
        $copy = $laptop->copy();

        // Storage cleared, signed in again: a new session and a new device, no prompt.
        $this->signIn($alice, $laptop);
        $this->registerDevice($laptop, $alice, 'after clearing storage');

        self::assertFalse($copy->signedIn(), 'the session the browser had before does not linger');
        self::assertTrue($laptop->signedIn());
    }

    public function testSigningOutEndsTheSessionEverywhere(): void
    {
        $alice = $this->makeUser('alice');
        $laptop = $this->signIn($alice);
        $copy = $laptop->copy();
        $laptop->post('/logout');

        self::assertFalse($laptop->signedIn());
        self::assertFalse($copy->signedIn());
    }
}
