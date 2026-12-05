<?php

declare(strict_types=1);

namespace Deost\Ams\Http;

use Deost\Ams\Auth\SessionRegistry;

/**
 * Who the current request is signed in as. The PHP session carries the user id and a
 * token; the token must have a live record in the SessionRegistry (checked once per
 * request by the kernel through verify()), so sessions can be ended server-side.
 */
final class Auth
{
    public static function id(): ?int
    {
        $id = $_SESSION['uid'] ?? null;

        return is_int($id) ? $id : null;
    }

    /** The registry token of this session, if signed in. */
    public static function token(): ?string
    {
        $token = $_SESSION['sid'] ?? null;

        return is_string($token) ? $token : null;
    }

    /** Sign the session out if its record was ended elsewhere (revocation, recovery, sign-out). */
    public static function verify(SessionRegistry $sessions): void
    {
        $id = self::id();
        if ($id === null) {
            return;
        }
        $token = self::token();
        if ($token === null || !$sessions->isLive($token, $id)) {
            $_SESSION = [];
        }
    }

    /** Called right after the password or a passkey was proved. */
    public static function login(SessionRegistry $sessions, int $userId): void
    {
        // Whatever this browser was signed in as before ends here, so a copy of the old
        // cookie does not outlive it. The new session starts with no device: the first
        // device call binds it again (an unbound session ends on any revocation).
        if (($old = self::token()) !== null) {
            $sessions->end($old);
        }
        // A fresh session ID on privilege change defeats session fixation.
        Session::regenerate();
        $_SESSION = ['uid' => $userId, 'sid' => $sessions->start($userId)];
    }

    public static function logout(SessionRegistry $sessions): void
    {
        if (($token = self::token()) !== null) {
            $sessions->end($token);
        }
        $_SESSION = [];
        Session::regenerate();
    }
}
