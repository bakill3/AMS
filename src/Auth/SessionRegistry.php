<?php

declare(strict_types=1);

namespace Deost\Ams\Auth;

/**
 * Server-side record of every signed-in session, so a session can be ended from
 * elsewhere (internal review #4).
 *
 * The PHP session holds only the user id and a random session token. The record for
 * that token lives in Redis under `ams:auth:{token}` and says which account it is for,
 * when the password or a passkey was last proved on it, and which MLS devices it has
 * registered or used. A request whose token has no record is signed out, whatever the
 * PHP session says. Each account keeps a set of its tokens, so all of them, or those
 * bound to one device, can be ended together.
 */
final class SessionRegistry
{
    /** How recent a password or passkey proof must be for account changes. */
    public const REAUTH_WINDOW = 300;
    /** Matches the PHP session lifetime. */
    public const TTL = 60 * 60 * 24 * 7;

    public const KEY = 'ams:auth:';
    private const USER_KEY = 'ams:auth-user:';
    private const DEVICE_FIELD = 'd:';
    private const ACTS_FIELD = 'a:';

    public function __construct(private readonly \Redis $redis)
    {
    }

    /** Open a session for a user who has just proved their password or a passkey. Returns its token. */
    public function start(int $userId): string
    {
        $token = bin2hex(random_bytes(32));
        $now = (string) time();
        $this->redis->hMSet(self::KEY . $token, ['uid' => (string) $userId, 'created_at' => $now, 'auth_at' => $now]);
        $this->redis->expire(self::KEY . $token, self::TTL);
        $this->redis->sAdd(self::USER_KEY . $userId, $token);
        $this->redis->expire(self::USER_KEY . $userId, self::TTL);

        return $token;
    }

    /** Is this token a live session of this user? Keeps a live one alive for another TTL. */
    public function isLive(string $token, int $userId): bool
    {
        if (!self::wellFormed($token) || $this->redis->hGet(self::KEY . $token, 'uid') !== (string) $userId) {
            return false;
        }
        $this->redis->expire(self::KEY . $token, self::TTL);
        $this->redis->expire(self::USER_KEY . $userId, self::TTL);

        return true;
    }

    public function end(string $token): void
    {
        if (!self::wellFormed($token)) {
            return;
        }
        $uid = $this->redis->hGet(self::KEY . $token, 'uid');
        $this->redis->del(self::KEY . $token);
        if (is_string($uid) && ctype_digit($uid)) {
            $this->redis->sRem(self::USER_KEY . $uid, $token);
        }
    }

    /** End every session of the user except $keep. Returns how many ended. */
    public function endAll(int $userId, ?string $keep = null): int
    {
        return $this->endWhere($userId, $keep, static fn (): bool => true);
    }

    /**
     * End the sessions of the user that registered or used this device, and those that
     * never named a device at all: a stolen cookie need not touch any device endpoint,
     * so an unbound session cannot be told apart from one taken from the revoked device.
     * $keep, the session doing the revoking, stays but loses its binding to the device.
     */
    public function endForDevice(int $userId, string $deviceId, ?string $keep = null): int
    {
        if ($keep !== null && self::wellFormed($keep)) {
            $this->redis->hDel(self::KEY . $keep, self::DEVICE_FIELD . $deviceId, self::ACTS_FIELD . $deviceId);
        }

        return $this->endWhere($userId, $keep, static function (array $record) use ($deviceId): bool {
            $devices = array_filter(array_keys($record), static fn ($field): bool => str_starts_with((string) $field, self::DEVICE_FIELD));

            return $devices === [] || isset($record[self::DEVICE_FIELD . $deviceId]);
        });
    }

    /**
     * Remember that this session registered or used the device, so revoking the device
     * ends it. With `$actsFor` the session may also act for the device: ack its Welcomes
     * and take its history. That is for the session that registered the device, or one
     * that has just proved the password or a passkey.
     */
    public function bind(string $token, string $deviceId, bool $actsFor = false): void
    {
        $this->setIfLive($token, self::DEVICE_FIELD . $deviceId);
        if ($actsFor) {
            $this->setIfLive($token, self::ACTS_FIELD . $deviceId);
        }
    }

    /** Whether bind() let this session act for the device. */
    public function actsFor(string $token, string $deviceId): bool
    {
        return self::wellFormed($token) && $this->redis->hExists(self::KEY . $token, self::ACTS_FIELD . $deviceId);
    }

    /** The password or a passkey was just proved on this session. */
    public function authenticated(string $token): void
    {
        $this->setIfLive($token, 'auth_at');
    }

    /** Set a field to the current time, but never bring back a record ended meanwhile. */
    private function setIfLive(string $token, string $field): void
    {
        if (!self::wellFormed($token)) {
            return;
        }
        $this->redis->eval(
            "if redis.call('exists', KEYS[1]) == 1 then return redis.call('hset', KEYS[1], ARGV[1], ARGV[2]) end return 0",
            [self::KEY . $token, $field, (string) time()],
            1,
        );
    }

    public function recentlyAuthenticated(string $token): bool
    {
        if (!self::wellFormed($token)) {
            return false;
        }
        $at = $this->redis->hGet(self::KEY . $token, 'auth_at');

        return is_string($at) && ctype_digit($at) && time() - (int) $at <= self::REAUTH_WINDOW;
    }

    /** @param callable(array<string, string>): bool $match */
    private function endWhere(int $userId, ?string $keep, callable $match): int
    {
        $ended = 0;
        $tokens = $this->redis->sMembers(self::USER_KEY . $userId) ?: [];
        foreach ($tokens as $token) {
            $token = (string) $token;
            if ($token === $keep) {
                continue;
            }
            $record = $this->redis->hGetAll(self::KEY . $token) ?: [];
            if ($record === []) {
                // Expired on its own; drop it from the set.
                $this->redis->sRem(self::USER_KEY . $userId, $token);
                continue;
            }
            if (($record['uid'] ?? null) === (string) $userId && $match($record)) {
                $this->redis->del(self::KEY . $token);
                $this->redis->sRem(self::USER_KEY . $userId, $token);
                $ended++;
            }
        }

        return $ended;
    }

    private static function wellFormed(string $token): bool
    {
        return strlen($token) === 64 && ctype_xdigit($token);
    }
}
