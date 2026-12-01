<?php

declare(strict_types=1);

namespace Deost\Ams\Controllers;

use Deost\Ams\App;
use Deost\Ams\Http\Auth;
use Deost\Ams\Http\HttpError;

abstract class Controller
{
    public function __construct(protected readonly App $app)
    {
    }

    protected function userId(): int
    {
        return Auth::id() ?? throw new HttpError(401, 'You are not signed in.');
    }

    /** @param array<string, string> $params */
    protected function intParam(array $params, string $name): int
    {
        $value = $params[$name] ?? '';
        if (!ctype_digit($value)) {
            throw new HttpError(404, 'Not found.');
        }

        return (int) $value;
    }
}
