<?php

declare(strict_types=1);

namespace Deost\Ams\Http;

/**
 * Synchroniser-token CSRF protection: forms send `_csrf`, fetch() sends `X-CSRF-Token`.
 */
final class Csrf
{
    public static function token(): string
    {
        if (!isset($_SESSION['_csrf']) || !is_string($_SESSION['_csrf'])) {
            $_SESSION['_csrf'] = bin2hex(random_bytes(32));
        }

        return $_SESSION['_csrf'];
    }

    public static function validate(Request $request): bool
    {
        $expected = $_SESSION['_csrf'] ?? null;
        $given = $request->header('X-CSRF-Token') ?? $request->string('_csrf');

        return is_string($expected) && $given !== '' && hash_equals($expected, $given);
    }
}
