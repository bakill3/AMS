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

    /**
     * Account changes (devices, passkeys, the recovery code) need the password or a passkey
     * proved on this session within the last few minutes, not just the session: a stolen
     * cookie alone must not be enough to add a way in. Signing in counts as a proof.
     */
    protected function requireRecentAuth(): void
    {
        $this->userId();
        if (!$this->recentlyAuthenticated()) {
            throw HttpError::reauthRequired();
        }
    }

    protected function recentlyAuthenticated(): bool
    {
        $token = Auth::token();

        return $token !== null && $this->app->sessions()->recentlyAuthenticated($token);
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
