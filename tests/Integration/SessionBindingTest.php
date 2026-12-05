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

        // Signing in again in the same browser restores the device from storage: no new
        // registration, but the first device call binds the new session to it.
        $this->signIn($alice, $laptop);
        self::assertSame(200, $laptop->get("/api/devices/{$device}/welcomes")['status']);

        $phone = $this->signIn($alice);
        self::assertSame(200, $phone->post("/api/devices/{$device}/revoke")['status']);
        self::assertFalse($laptop->signedIn());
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
