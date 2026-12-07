<?php

declare(strict_types=1);

namespace Deost\Ams\Auth;

use Deost\Ams\Http\HttpError;
use Deost\Ams\Support\IpAddress;
use Deost\Ams\Support\RateLimiter;

/**
 * Brute-force protection for sign-in that counts failures, not sign-ins.
 *
 * Counting every attempt per IP locks out everyone behind one address (an office, a
 * campus, carrier-grade NAT) once a handful of them sign in correctly. Here only wrong
 * passwords count, on three keys:
 *
 *  - account and IP: the tight limit, cleared by a correct sign-in from that IP;
 *  - IP: one address guessing many accounts;
 *  - account: many addresses guessing one account. Higher, because anyone can push it
 *    and it locks the real owner out for its window too.
 *
 * Every request also counts toward a generous per-IP cap, because each verification
 * costs the server a password_verify(). "IP" is the address's rate key: an IPv6 client
 * is counted by its /64, so stepping through its own network resets nothing.
 */
final class LoginThrottle
{
    public const FAILURES_PER_ACCOUNT_AND_IP = 10;
    public const FAILURES_PER_IP = 50;
    public const FAILURES_PER_ACCOUNT = 100;
    public const FAILURE_WINDOW = 900;
    public const REQUESTS_PER_IP = 60;
    public const REQUEST_WINDOW = 300;

    private const MESSAGE = 'Too many attempts. Take a breath and try again in a few minutes.';

    public function __construct(private readonly RateLimiter $limiter)
    {
    }

    /** Call before verifying. Refuses with 429 when any limit is reached. */
    public function check(string $username, string $ip): void
    {
        $ip = IpAddress::rateKey($ip);
        $account = self::account($username);
        if (!$this->limiter->attempt("login-req:{$ip}", self::REQUESTS_PER_IP, self::REQUEST_WINDOW)
            || $this->limiter->count("login-fail:{$account}:{$ip}") >= self::FAILURES_PER_ACCOUNT_AND_IP
            || $this->limiter->count("login-fail-ip:{$ip}") >= self::FAILURES_PER_IP
            || $this->limiter->count("login-fail-acct:{$account}") >= self::FAILURES_PER_ACCOUNT) {
            throw new HttpError(429, self::MESSAGE);
        }
    }

    public function failed(string $username, string $ip): void
    {
        $ip = IpAddress::rateKey($ip);
        $account = self::account($username);
        $this->limiter->hit("login-fail:{$account}:{$ip}", self::FAILURE_WINDOW);
        $this->limiter->hit("login-fail-ip:{$ip}", self::FAILURE_WINDOW);
        $this->limiter->hit("login-fail-acct:{$account}", self::FAILURE_WINDOW);
    }

    /** A correct password from this IP clears its failures for the account. */
    public function succeeded(string $username, string $ip): void
    {
        $this->limiter->clear('login-fail:' . self::account($username) . ':' . IpAddress::rateKey($ip));
    }

    /** Usernames are case-insensitive; hashing keeps raw input out of Redis key names. */
    private static function account(string $username): string
    {
        return substr(hash('sha256', strtolower(trim($username))), 0, 32);
    }
}
