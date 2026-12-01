<?php

declare(strict_types=1);

namespace Deost\Ams\Http;

final class Auth
{
    public static function id(): ?int
    {
        $id = $_SESSION['uid'] ?? null;

        return is_int($id) ? $id : null;
    }

    public static function login(int $userId): void
    {
        // A fresh session ID on privilege change defeats session fixation.
        session_regenerate_id(true);
        $_SESSION = ['uid' => $userId];
    }

    public static function logout(): void
    {
        $_SESSION = [];
        session_regenerate_id(true);
    }
}
