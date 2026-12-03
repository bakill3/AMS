<?php

declare(strict_types=1);

namespace Deost\Ams\Federation;

/** One HTTP request to another server. Status and body come back together; nothing throws on 4xx or 5xx. */
interface Transport
{
    /**
     * @param array<string, string> $headers
     * @return array{status: int, body: string}
     */
    public function request(string $method, string $url, array $headers = [], string $body = ''): array;
}
