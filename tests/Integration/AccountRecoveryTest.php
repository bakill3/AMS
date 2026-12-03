<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\Crypto\Protocol;

/**
 * Account recovery: a code the user keeps offline wraps the identity; proving the code
 * swaps the password-derived credentials and nothing else.
 */
final class AccountRecoveryTest extends IntegrationTestCase
{
    private const BLOB_BYTES = 24 + 32 + 64 + 16;

    /** @return array{auth: string, wrapped: string} base64 pieces a browser would send */
    private static function recoveryMaterial(): array
    {
        return ['auth' => base64_encode(random_bytes(32)), 'wrapped' => base64_encode(random_bytes(self::BLOB_BYTES))];
    }

    /** @return array<string, string|int> new password credentials as the browser posts them */
    private static function newCredentials(): array
    {
        return [
            'auth_key' => base64_encode(random_bytes(32)),
            'kdf_salt' => base64_encode(random_bytes(16)),
            'kdf_ops' => 2,
            'kdf_mem' => 67108864,
            'identity_ciphertext' => base64_encode(random_bytes(self::BLOB_BYTES)),
        ];
    }

    public function testRecoveryReplacesThePasswordAndKeepsTheIdentity(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $accounts = $app->accounts();

        self::assertFalse($accounts->recoveryStatus($alice['id'])['enabled']);
        $material = self::recoveryMaterial();
        $status = $accounts->setRecovery($alice['id'], ['recovery_auth' => $material['auth'], 'wrapped_identity' => $material['wrapped']]);
        self::assertTrue($status['enabled']);
        self::assertNotNull($status['created_at']);

        // Step one hands back exactly the wrapped identity the browser stored.
        self::assertSame($material['wrapped'], $accounts->startRecovery($alice['username'], $material['auth']));

        $before = $accounts->vaultFor($alice['id']);
        $new = self::newCredentials();
        $user = $accounts->finishRecovery(strtoupper($alice['username']), $material['auth'], $new);
        self::assertNotNull($user);
        self::assertSame($alice['id'], $user['id']);

        $after = $accounts->vaultFor($alice['id']);
        self::assertSame($new['identity_ciphertext'], $after['identity_ciphertext']);
        self::assertSame($new['kdf_salt'], $after['kdf']['salt']);
        self::assertNotSame($before['identity_ciphertext'], $after['identity_ciphertext']);

        // The old password is gone, the new one works, and the public identity did not move.
        $oldSalt = base64_decode($before['kdf']['salt'], true);
        self::assertNotFalse($oldSalt);
        self::assertNull($accounts->login($alice['username'], base64_encode(Protocol::deriveKeys($alice['password'], $oldSalt)['auth'])));
        $again = $accounts->login($alice['username'], $new['auth_key']);
        self::assertNotNull($again);
        self::assertSame(base64_encode($alice['box_public']), $again['box_public']);
        self::assertSame(base64_encode($alice['sign_public']), $again['sign_public']);

        // The code stays valid: the identity it wraps has not changed.
        self::assertSame($material['wrapped'], $accounts->startRecovery($alice['username'], $material['auth']));

        self::assertFalse($accounts->removeRecovery($alice['id'])['enabled']);
        self::assertNull($accounts->startRecovery($alice['username'], $material['auth']));
    }

    public function testWrongCodesUnknownUsersAndAccountsWithoutRecoveryFailAlike(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $accounts = $app->accounts();
        $material = self::recoveryMaterial();
        $accounts->setRecovery($alice['id'], ['recovery_auth' => $material['auth'], 'wrapped_identity' => $material['wrapped']]);

        self::assertNull($accounts->startRecovery($alice['username'], base64_encode(random_bytes(32))), 'wrong code');
        self::assertNull($accounts->startRecovery($alice['username'], 'not base64!'), 'malformed code');
        self::assertNull($accounts->startRecovery($bob['username'], $material['auth']), 'account without recovery');
        self::assertNull($accounts->startRecovery('nobody_here', $material['auth']), 'unknown user');

        $vault = $accounts->vaultFor($alice['id']);
        self::assertNull($accounts->finishRecovery($alice['username'], base64_encode(random_bytes(32)), self::newCredentials()));
        self::assertSame($vault, $accounts->vaultFor($alice['id']), 'a failed finish changes nothing');

        $this->assertHttpError(422, fn () => $accounts->finishRecovery($alice['username'], $material['auth'], [...self::newCredentials(), 'kdf_ops' => 1]), 'weak KDF');
        $this->assertHttpError(422, fn () => $accounts->finishRecovery($alice['username'], $material['auth'], [...self::newCredentials(), 'identity_ciphertext' => base64_encode('short')]), 'bad blob');
        $this->assertHttpError(422, fn () => $accounts->setRecovery($alice['id'], ['recovery_auth' => base64_encode('short'), 'wrapped_identity' => $material['wrapped']]));
        self::assertSame($vault, $accounts->vaultFor($alice['id']));
    }

    public function testReplacingTheCodeInvalidatesTheOldOne(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $accounts = $app->accounts();
        $first = self::recoveryMaterial();
        $second = self::recoveryMaterial();
        $accounts->setRecovery($alice['id'], ['recovery_auth' => $first['auth'], 'wrapped_identity' => $first['wrapped']]);
        $accounts->setRecovery($alice['id'], ['recovery_auth' => $second['auth'], 'wrapped_identity' => $second['wrapped']]);

        self::assertNull($accounts->startRecovery($alice['username'], $first['auth']));
        self::assertSame($second['wrapped'], $accounts->startRecovery($alice['username'], $second['auth']));
    }
}
