<?php

declare(strict_types=1);

namespace Deost\Ams\Http;

final class Router
{
    /** @var list<Route> */
    private array $routes = [];

    /**
     * @param array{0: class-string, 1: string} $handler
     * @param array{session?: bool, auth?: bool} $options
     */
    public function get(string $pattern, array $handler, array $options = []): self
    {
        return $this->add('GET', $pattern, $handler, $options);
    }

    /**
     * @param array{0: class-string, 1: string} $handler
     * @param array{session?: bool, auth?: bool} $options
     */
    public function post(string $pattern, array $handler, array $options = []): self
    {
        return $this->add('POST', $pattern, $handler, $options);
    }

    /**
     * @param array{0: class-string, 1: string} $handler
     * @param array{session?: bool, auth?: bool} $options
     */
    public function add(string $method, string $pattern, array $handler, array $options = []): self
    {
        $regex = '#^' . preg_replace('#\{(\w+)\}#', '(?P<$1>[^/]+)', $pattern) . '$#';
        $this->routes[] = new Route(
            $method,
            $pattern,
            $regex,
            $handler,
            $options['session'] ?? true,
            $options['auth'] ?? false,
        );

        return $this;
    }

    /**
     * @return array{0: Route, 1: array<string, string>}|int a match, or 404 / 405
     */
    public function match(string $method, string $path): array|int
    {
        $pathMatched = false;
        $lookup = $method === 'HEAD' ? 'GET' : $method;

        foreach ($this->routes as $route) {
            if (preg_match($route->regex, $path, $matches) !== 1) {
                continue;
            }
            $pathMatched = true;

            if ($route->method === $lookup) {
                $params = array_filter($matches, static fn ($key) => is_string($key), ARRAY_FILTER_USE_KEY);

                return [$route, $params];
            }
        }

        return $pathMatched ? 405 : 404;
    }
}
