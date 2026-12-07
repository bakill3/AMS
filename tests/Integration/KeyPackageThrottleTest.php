<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\Mls\KeyPackageThrottle;

/**
 * Claiming takes a key package from every device of each person named. Without a
 * limit one account could empty everyone's pool until their devices come back online
 * to top it up.
 */
final class KeyPackageThrottleTest extends IntegrationTestCase
{
    /** @return array{id: int, device_id: string} */
    private function addDevice(array $user, int $packages): array
    {
        $device = $this->registerMlsDevice($user, 'phone');
        $blobs = [];
        for ($i = 0; $i < $packages; $i++) {
            $blobs[] = base64_encode(random_bytes(300));
        }
        $this->appWithDatabase()->mls()->publishKeyPackages($user['id'], $device['device_id'], $blobs);

        return ['id' => $device['id'], 'device_id' => $device['device_id']];
    }

    public function testOneAccountCannotDrainAnothersPackages(): void
    {
        $app = $this->appWithDatabase();
        $mallory = $this->makeUser('mallory');
        $bob = $this->makeUser('bob');
        $carol = $this->makeUser('carol');
        $this->addDevice($bob, 40);

        for ($i = 0; $i < KeyPackageThrottle::PER_PERSON; $i++) {
            self::assertNotNull($app->mls()->claimKeyPackages($mallory['id'], [$bob['username']])['devices'][0]['key_package']);
        }
        $this->assertHttpError(429, fn () => $app->mls()->claimKeyPackages($mallory['id'], [$bob['username']]), 'the next claim of the same person');

        // Someone else can still add bob, and the refused claim took nothing.
        $left = (int) $app->pdo()->query("SELECT COUNT(*) FROM key_packages kp JOIN devices d ON d.id = kp.device_id WHERE d.user_id = {$bob['id']} AND kp.claimed_at IS NULL")->fetchColumn();
        self::assertSame(40 - KeyPackageThrottle::PER_PERSON, $left);
        self::assertNotNull($app->mls()->claimKeyPackages($carol['id'], [$bob['username']])['devices'][0]['key_package']);
    }

    public function testClaimingYourOwnDevicesIsNotLimited(): void
    {
        // Every open tab claims its own account's packages when a new device of the
        // account joins its groups: once per group.
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $this->addDevice($alice, 30);
        for ($i = 0; $i < KeyPackageThrottle::PER_PERSON + 5; $i++) {
            $app->mls()->claimKeyPackages($alice['id'], [$alice['username']]);
        }
        $this->addToAssertionCount(1);
    }

    public function testAGroupOfManyPeopleFitsTheTotal(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $people = [];
        for ($i = 0; $i < 12; $i++) {
            $people[] = $this->makeUser('p')['username'];
        }
        $claim = $app->mls()->claimKeyPackages($alice['id'], $people);
        self::assertCount(12, $claim['users']);
    }

    public function testThePerAccountTotalHolds(): void
    {
        $throttle = new KeyPackageThrottle($this->appWithDatabase()->rateLimiter());
        $claimer = random_int(10_000_000, 99_999_999);
        $names = array_map(static fn (int $i): string => "u{$i}", range(1, KeyPackageThrottle::PER_ACCOUNT));
        $throttle->local($claimer, $names);
        $this->assertHttpError(429, fn () => $throttle->local($claimer, ['one-more']));
    }
}
