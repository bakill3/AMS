<?php

declare(strict_types=1);

namespace Deost\Ams\Entropy;

interface HttpTransport
{
    /**
     * POST a JSON payload and return the raw response body.
     *
     * @param array<string, mixed> $payload
     *
     * @throws EntropyUnavailable on network failure or an HTTP error status
     */
    public function postRaw(string $url, array $payload, float $timeoutSeconds): string;

    /**
     * GET and return the raw response body.
     *
     * @param list<string> $headers extra request headers, "Name: value"
     *
     * @throws EntropyUnavailable on network failure or an HTTP error status
     */
    public function getRaw(string $url, float $timeoutSeconds, array $headers = []): string;
}
