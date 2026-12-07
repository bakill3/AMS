<?php

declare(strict_types=1);

namespace Deost\Ams\Mls;

use Deost\Ams\Http\HttpError;

/**
 * The random id a client picks when it creates an MLS conversation. The client binds the
 * group to it inside MLS (a group context extension, see core/src/mls.rs), and every
 * member's device checks that the conversation record and the group agree. The server
 * stores and returns it; it is not secret.
 */
final class ConversationUid
{
    /** 32 lowercase hex characters (16 random bytes), or null when none was given. */
    public static function parse(mixed $value): ?string
    {
        if ($value === null || $value === '') {
            return null;
        }
        if (!is_string($value) || preg_match('/\A[0-9a-f]{32}\z/', $value) !== 1) {
            throw new HttpError(422, 'Malformed conversation uid: 32 lowercase hex characters expected.');
        }

        return $value;
    }
}
