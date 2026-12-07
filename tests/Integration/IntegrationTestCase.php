<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\App;
use Deost\Ams\Crypto\Protocol;
use Deost\Ams\Http\HttpError;
use Deost\Ams\Mls\DeliveryService;
use Deost\Ams\Support\Database;
use Deost\Ams\Support\Env;
use PHPUnit\Framework\TestCase;

/**
 * Runs against real MariaDB + Redis (docker compose --profile test run --rm test).
 * Skips cleanly when those services are not reachable.
 */
abstract class IntegrationTestCase extends TestCase
{
    private static ?App $app = null;
    private static bool $migrated = false;

    protected function app(): App
    {
        if (!extension_loaded('redis')) {
            self::markTestSkipped('ext-redis is not installed.');
        }
        if (Env::get('APP_KEY') === null) {
            $_ENV['APP_KEY'] = 'base64:' . base64_encode(str_repeat("\x42", 32));
        }
        if (self::$app === null) {
            self::$app = App::boot(dirname(__DIR__, 2));
            // Tests must never spend a real random.org quota.
            foreach (['RANDOMORG_API_KEY', 'RANDOMORG_API'] as $name) {
                unset($_ENV[$name], $_SERVER[$name]);
                putenv($name);
            }
        }

        try {
            self::$app->redis()->ping();
        } catch (\Throwable $e) {
            self::markTestSkipped('Redis is not reachable: ' . $e->getMessage());
        }

        return self::$app;
    }

    protected function appWithDatabase(): App
    {
        $app = $this->app();

        try {
            $pdo = $app->pdo();
        } catch (\Throwable $e) {
            self::markTestSkipped('Database is not reachable: ' . $e->getMessage());
        }

        if (!self::$migrated) {
            if (Database::hasLegacySchema($pdo)) {
                Database::dropAll($pdo);
            }
            Database::migrate($pdo, $app->root . '/database/schema.sql');
            self::$migrated = true;
        }

        return $app;
    }

    protected function assertHttpError(int $status, callable $fn, string $message = ''): void
    {
        try {
            $fn();
            self::fail("Expected HTTP {$status}. {$message}");
        } catch (HttpError $e) {
            self::assertSame($status, $e->status, $message . ' ' . $e->getMessage());
        }
    }

    protected static function uniqueName(string $prefix): string
    {
        return substr($prefix . '_' . bin2hex(random_bytes(5)), 0, 24);
    }

    /**
     * Register a user the way a browser would (cheap KDF parameters would be rejected,
     * so this uses the real ones).
     *
     * @return array{id: int, username: string, box_public: string, box_secret: string, sign_public: string, sign_secret: string, password: string}
     */
    protected function makeUser(string $prefix): array
    {
        $app = $this->appWithDatabase();
        $username = self::uniqueName($prefix);
        $password = 'correct horse ' . $username;
        $salt = random_bytes(Protocol::SALT_BYTES);
        $keys = Protocol::deriveKeys($password, $salt);
        $identity = Protocol::newIdentity();

        $user = $app->accounts()->register([
            'username' => $username,
            'display_name' => ucfirst($prefix),
            'auth_key' => base64_encode($keys['auth']),
            'kdf_salt' => base64_encode($salt),
            'kdf_ops' => Protocol::KDF_OPS,
            'kdf_mem' => Protocol::KDF_MEM,
            'box_public' => base64_encode($identity['box_public']),
            'sign_public' => base64_encode($identity['sign_public']),
            'identity_ciphertext' => base64_encode(Protocol::sealIdentity($identity['box_secret'], $identity['sign_secret'], $keys['unlock'], Protocol::identityContext($username))),
        ]);

        return ['id' => $user['id'], 'username' => $username, 'password' => $password] + $identity;
    }

    /**
     * Register an MLS device for $user with a fresh signature key, bound to the user's
     * identity key as a browser would.
     *
     * @param array{id: int, sign_secret: string} $user
     * @return array{id: int, device_id: string, row: int, mls_public: string, signature: string}
     */
    protected function registerMlsDevice(array $user, string $label = 'laptop'): array
    {
        $deviceId = bin2hex(random_bytes(16));
        $mlsPublic = base64_encode(sodium_crypto_sign_publickey(sodium_crypto_sign_keypair()));
        $sig = base64_encode(sodium_crypto_sign_detached(DeliveryService::bindingMessage($user['id'], $deviceId, $mlsPublic), $user['sign_secret']));
        $device = $this->appWithDatabase()->mls()->registerDevice($user['id'], $deviceId, $label, $mlsPublic, $sig);

        return ['id' => $user['id'], 'device_id' => $deviceId, 'row' => $device['id'], 'mls_public' => $mlsPublic, 'signature' => $sig];
    }

    /** Random bytes standing in for an MLS message, commit or welcome the server only stores. */
    protected static function blob(int $bytes = 80): string
    {
        return base64_encode(random_bytes($bytes));
    }

    /**
     * @param list<array{id: int, box_public: string}> $members
     * @return array<string, string>
     */
    protected static function seal(string $key, array $members): array
    {
        $out = [];
        foreach ($members as $m) {
            $out[(string) $m['id']] = base64_encode(Protocol::sealKey($key, $m['box_public']));
        }

        return $out;
    }
}
