<?php

declare(strict_types=1);

namespace Deost\Ams\Http;

/** An error that is safe to show to the user, with an HTTP status. */
final class HttpError extends \RuntimeException
{
    public function __construct(public readonly int $status, string $message)
    {
        parent::__construct($message, $status);
    }
}
