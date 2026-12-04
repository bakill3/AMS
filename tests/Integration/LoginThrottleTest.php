<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\Auth\LoginThrottle;

/**
 * Sign-in throttling counts wrong passwords, not sign-ins. Each test uses its own
 * addresses and names so leftover counters from other runs cannot interfere.
 */
final class LoginThrottleTest extends IntegrationTestCase
{
    private function throttle(): LoginThrottle
    {
        return $this->app()->loginThrottle();
    }

    private static function ip(): string
    {
        return '198.51.100.' . random_int(1, 254) . '-' . bin2hex(random_bytes(4));
    }

    private static function account(): string
    {
        return 'user_' . bin2hex(random_bytes(5));
    }

    public function testCorrectSignInsFromOneAddressAreNeverLockedOutByEachOther(): void
    {
        $ip = self::ip();
        // Far more successful sign-ins than the old per-IP limit of ten, as an office
        // behind one NAT would make.
        for ($i = 0; $i < 40; $i++) {
            $name = self::account();
            $this->throttle()->check($name, $ip);
            $this->throttle()->succeeded($name, $ip);
        }
        $this->addToAssertionCount(1);
    }

    public function testWrongPasswordsForOneAccountFromOneAddressAreLimited(): void
    {
        $ip = self::ip();
        $name = self::account();
        for ($i = 0; $i < LoginThrottle::FAILURES_PER_ACCOUNT_AND_IP; $i++) {
            $this->throttle()->check($name, $ip);
            $this->throttle()->failed($name, $ip);
        }
        $this->assertHttpError(429, fn () => $this->throttle()->check($name, $ip));
        $this->assertHttpError(429, fn () => $this->throttle()->check(strtoupper($name), $ip), 'usernames are case-insensitive');

        // Another account from the same address is still fine, and so is this account
        // from another address.
        $this->throttle()->check(self::account(), $ip);
        $this->throttle()->check($name, self::ip());
    }

    public function testACorrectPasswordClearsThatAddressesFailures(): void
    {
        $ip = self::ip();
        $name = self::account();
        for ($i = 0; $i < LoginThrottle::FAILURES_PER_ACCOUNT_AND_IP - 1; $i++) {
            $this->throttle()->failed($name, $ip);
        }
        $this->throttle()->succeeded($name, $ip);
        for ($i = 0; $i < LoginThrottle::FAILURES_PER_ACCOUNT_AND_IP - 1; $i++) {
            $this->throttle()->failed($name, $ip);
        }
        $this->throttle()->check($name, $ip);
        $this->addToAssertionCount(1);
    }

    public function testOneAddressGuessingManyAccountsIsLimited(): void
    {
        $ip = self::ip();
        for ($i = 0; $i < LoginThrottle::FAILURES_PER_IP; $i++) {
            $this->throttle()->failed(self::account(), $ip);
        }
        $this->assertHttpError(429, fn () => $this->throttle()->check(self::account(), $ip));
    }

    public function testManyAddressesGuessingOneAccountAreLimited(): void
    {
        $name = self::account();
        for ($i = 0; $i < LoginThrottle::FAILURES_PER_ACCOUNT; $i++) {
            $this->throttle()->failed($name, self::ip());
        }
        $this->assertHttpError(429, fn () => $this->throttle()->check($name, self::ip()));
    }

    public function testRequestFloodsAreCappedEvenWithoutFailures(): void
    {
        $ip = self::ip();
        for ($i = 0; $i < LoginThrottle::REQUESTS_PER_IP; $i++) {
            $this->throttle()->check(self::account(), $ip);
        }
        $this->assertHttpError(429, fn () => $this->throttle()->check(self::account(), $ip));
    }
}
