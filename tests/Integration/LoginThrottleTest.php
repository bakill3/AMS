<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\Auth\LoginThrottle;
use Deost\Ams\Crypto\Protocol;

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

    /**
     * One IPv6 network is one address: a host given a /64 must not get a fresh bucket for
     * every address in it (review 2, finding 6).
     */
    public function testAddressesInOneIpv6NetworkShareTheirLimits(): void
    {
        $net = sprintf('2001:db8:%x:%x:', random_int(1, 0xffff), random_int(1, 0xffff));
        for ($i = 0; $i < LoginThrottle::FAILURES_PER_IP; $i++) {
            $this->throttle()->failed(self::account(), $net . sprintf('%x::%x', $i + 1, random_int(1, 0xffff)));
        }
        $this->assertHttpError(429, fn () => $this->throttle()->check(self::account(), $net . 'ffff::1'), 'another address in the same /64');
        $this->throttle()->check(self::account(), sprintf('2001:db8:%x:%x::1', random_int(1, 0xffff), random_int(1, 0xffff)));

        $name = self::account();
        $net = sprintf('2001:db8:%x:%x:', random_int(1, 0xffff), random_int(1, 0xffff));
        for ($i = 0; $i < LoginThrottle::FAILURES_PER_ACCOUNT_AND_IP; $i++) {
            $this->throttle()->failed($name, $net . sprintf('%x::1', $i + 1));
        }
        $this->assertHttpError(429, fn () => $this->throttle()->check($name, $net . 'abcd::1'));
    }

    /**
     * Sign-in matches usernames under a case- and accent-insensitive collation, so
     * "ａlice" or "álice" found alice while the throttle counted them as other accounts.
     * Only names registration could have created are looked up (review 2, finding 6).
     */
    public function testUsernamesRegistrationCouldNotCreateAreNeverLookedUp(): void
    {
        $app = $this->appWithDatabase();
        $user = $this->makeUser('alice');
        $salt = $app->accounts()->kdfParams($user['username'])['salt'];
        $authKey = base64_encode(Protocol::deriveKeys($user['password'], (string) base64_decode($salt, true))['auth']);
        $rest = substr($user['username'], 1);

        foreach (["\u{FF41}{$rest}", "\u{E1}{$rest}", "\u{C1}{$rest}", "a\u{301}{$rest}", "{$user['username']}\u{3000}", $user['username'] . str_repeat('x', 30)] as $variant) {
            $res = (new KernelClient($app))->post('/login', ['username' => $variant, 'auth_key' => $authKey]);
            self::assertSame(422, $res['status'], bin2hex($variant));
            self::assertNotSame($salt, $app->accounts()->kdfParams($variant)['salt'], 'a decoy salt, not the account\'s: ' . bin2hex($variant));
            self::assertNull($app->accounts()->login($variant, $authKey), bin2hex($variant));
        }
        $wrongCase = (new KernelClient($app))->post('/login', ['username' => ' ' . strtoupper($user['username']) . ' ', 'auth_key' => $authKey]);
        self::assertSame(200, $wrongCase['status'], 'ASCII case and spaces are folded exactly as at registration');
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
