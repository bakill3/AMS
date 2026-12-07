<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\App;
use Deost\Ams\Http\Request;

/**
 * One browser talking to the kernel in-process. It keeps the server-side session data
 * a cookie would point at (on the command line Session::start leaves $_SESSION to the
 * caller), so a test can hold several sessions at once, or copy one the way a thief
 * who took the cookie would.
 */
final class KernelClient
{
    /** @var array<mixed> */
    public array $session = [];

    private readonly string $ip;

    /** Each client gets its own address, so sign-in throttles from earlier runs do not carry over. */
    public function __construct(private readonly App $app, ?string $ip = null)
    {
        $this->ip = $ip ?? sprintf('10.%d.%d.%d', random_int(0, 255), random_int(0, 255), random_int(1, 254));
    }

    /**
     * @param array<string, mixed> $body
     * @return array{status: int, body: array<string, mixed>}
     */
    public function call(string $method, string $path, array $body = [], bool $csrf = true): array
    {
        // A session without a CSRF token is one whose page has not loaded yet; the sign-in
        // page, which a browser shows first, would hand one out.
        $this->session['_csrf'] ??= bin2hex(random_bytes(32));
        $_SESSION = $this->session;
        $server = ['REMOTE_ADDR' => $this->ip, 'HTTP_HOST' => 'localhost', 'CONTENT_TYPE' => 'application/json'];
        $token = $_SESSION['_csrf'] ?? null;
        if ($csrf && is_string($token)) {
            $server['HTTP_X_CSRF_TOKEN'] = $token;
        }
        try {
            $response = $this->app->kernel()->handle(new Request($method, $path, [], [], $server, json_encode($body === [] ? new \stdClass() : $body, JSON_THROW_ON_ERROR)));
        } finally {
            $this->session = $_SESSION;
            $_SESSION = [];
        }
        $decoded = json_decode($response->body, true);

        return ['status' => $response->status, 'body' => is_array($decoded) ? $decoded : []];
    }

    /**
     * @param array<string, mixed> $body
     * @return array{status: int, body: array<string, mixed>}
     */
    public function post(string $path, array $body = []): array
    {
        return $this->call('POST', $path, $body);
    }

    /** @return array{status: int, body: array<string, mixed>} */
    public function get(string $path): array
    {
        return $this->call('GET', $path);
    }

    /** A second holder of the same session: what a stolen cookie gives. */
    public function copy(): self
    {
        $other = new self($this->app);
        $other->session = $this->session;

        return $other;
    }

    public function signedIn(): bool
    {
        return $this->get('/api/me')['status'] === 200;
    }
}
