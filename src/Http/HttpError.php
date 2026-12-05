<?php

declare(strict_types=1);

namespace Deost\Ams\Http;

/** An error that is safe to show to the user, with an HTTP status. */
final class HttpError extends \RuntimeException
{
    /** @param bool $reauth the client should ask for the password or a passkey, then retry */
    public function __construct(public readonly int $status, string $message, public readonly bool $reauth = false)
    {
        parent::__construct($message, $status);
    }

    public static function reauthRequired(): self
    {
        return new self(403, 'Confirm your password or passkey to make this change.', true);
    }
}
