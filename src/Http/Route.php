<?php

declare(strict_types=1);

namespace Deost\Ams\Http;

final class Route
{
    /**
     * @param array{0: class-string, 1: string} $handler
     */
    public function __construct(
        public readonly string $method,
        public readonly string $pattern,
        public readonly string $regex,
        public readonly array $handler,
        public readonly bool $session = true,
        public readonly bool $auth = false,
    ) {
    }
}
