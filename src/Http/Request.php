<?php

declare(strict_types=1);

namespace Deost\Ams\Http;

use Deost\Ams\Support\Env;

final class Request
{
    /** @var array<string, mixed>|null */
    private ?array $json = null;

    /**
     * @param array<string, mixed> $query
     * @param array<string, mixed> $post
     * @param array<string, mixed> $server
     */
    public function __construct(
        public readonly string $method,
        public readonly string $path,
        private readonly array $query = [],
        private readonly array $post = [],
        private readonly array $server = [],
        private readonly string $body = '',
    ) {
    }

    public static function fromGlobals(): self
    {
        $path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
        $path = is_string($path) && $path !== '' ? $path : '/';
        if ($path !== '/') {
            $path = rtrim($path, '/');
        }

        return new self(
            strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET'),
            $path,
            $_GET,
            $_POST,
            $_SERVER,
            (string) file_get_contents('php://input'),
        );
    }

    public function query(string $key, ?string $default = null): ?string
    {
        $value = $this->query[$key] ?? null;

        return is_string($value) ? $value : $default;
    }

    public function queryInt(string $key): ?int
    {
        $value = $this->query($key);

        return $value !== null && ctype_digit($value) ? (int) $value : null;
    }

    /** A form field or JSON body field. */
    public function input(string $key, mixed $default = null): mixed
    {
        if ($this->isJson()) {
            return $this->json()[$key] ?? $default;
        }

        return $this->post[$key] ?? $default;
    }

    public function string(string $key): string
    {
        $value = $this->input($key);

        return is_string($value) ? $value : '';
    }

    public function header(string $name): ?string
    {
        $normalised = strtoupper(str_replace('-', '_', $name));
        $value = $this->server['HTTP_' . $normalised] ?? ($normalised === 'CONTENT_TYPE' ? ($this->server['CONTENT_TYPE'] ?? null) : null);

        return is_string($value) ? $value : null;
    }

    /** A cookie the client sent, read from the Cookie header. */
    public function cookie(string $name): ?string
    {
        foreach (explode(';', $this->header('Cookie') ?? '') as $pair) {
            [$key, $value] = array_map('trim', explode('=', $pair, 2)) + [1 => null];
            if ($key === $name && $value !== null) {
                return urldecode($value);
            }
        }

        return null;
    }

    /** The raw request body (used for encrypted attachment uploads). */
    public function body(): string
    {
        return $this->body;
    }

    /** @return array<string, mixed> the decoded JSON body */
    public function all(): array
    {
        return $this->isJson() ? $this->json() : $this->post;
    }

    /** The query string as sent, without the leading question mark. */
    public function rawQuery(): string
    {
        $uri = (string) ($this->server['REQUEST_URI'] ?? '');
        $q = parse_url($uri, PHP_URL_QUERY);
        if (is_string($q) && $q !== '') {
            return $q;
        }

        return $this->query === [] ? '' : http_build_query($this->query);
    }

    public function host(): string
    {
        $host = (string) ($this->server['HTTP_HOST'] ?? 'localhost');

        return strtolower((string) preg_replace('/:\d+$/', '', $host));
    }

    public function isJson(): bool
    {
        return str_contains(strtolower($this->header('Content-Type') ?? ''), 'application/json');
    }

    public function wantsJson(): bool
    {
        return str_starts_with($this->path, '/api/');
    }

    /** Client IP. Forwarded headers are honoured only behind a trusted proxy (TRUST_PROXY=true). */
    public function ip(): string
    {
        $forwarded = $this->server['HTTP_X_FORWARDED_FOR'] ?? null;
        if (Env::bool('TRUST_PROXY') && is_string($forwarded) && $forwarded !== '') {
            return trim(explode(',', $forwarded)[0]);
        }

        return (string) ($this->server['REMOTE_ADDR'] ?? '0.0.0.0');
    }

    public function isSecure(): bool
    {
        $https = $this->server['HTTPS'] ?? '';
        if ($https !== '' && $https !== 'off') {
            return true;
        }

        return Env::bool('TRUST_PROXY') && ($this->server['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https';
    }

    /** @return array<string, mixed> */
    private function json(): array
    {
        if ($this->json === null) {
            $decoded = json_decode($this->body, true);
            $this->json = is_array($decoded) ? $decoded : [];
        }

        return $this->json;
    }
}
