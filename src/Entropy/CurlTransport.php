<?php

declare(strict_types=1);

namespace Deost\Ams\Entropy;

final class CurlTransport implements HttpTransport
{
    public function postRaw(string $url, array $payload, float $timeoutSeconds): string
    {
        return $this->request($url, $timeoutSeconds, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => json_encode($payload, JSON_THROW_ON_ERROR),
            CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'Accept: application/json'],
        ]);
    }

    public function getRaw(string $url, float $timeoutSeconds, array $headers = []): string
    {
        return $this->request($url, $timeoutSeconds, [CURLOPT_HTTPHEADER => ['Accept: application/json', ...$headers]]);
    }

    /** @param array<int, mixed> $options */
    private function request(string $url, float $timeoutSeconds, array $options): string
    {
        $handle = curl_init($url);
        if ($handle === false) {
            throw new EntropyUnavailable('Unable to initialise cURL.');
        }

        curl_setopt_array($handle, $options + [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT_MS => (int) ($timeoutSeconds * 1000),
            CURLOPT_TIMEOUT_MS => (int) ($timeoutSeconds * 1000),
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_USERAGENT => 'AMS/2.0 (+https://github.com/bakill3/AMS)',
        ]);

        $body = curl_exec($handle);
        $status = curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        $error = curl_error($handle);
        curl_close($handle);

        if (!is_string($body)) {
            throw new EntropyUnavailable('Request failed: ' . ($error !== '' ? $error : 'unknown error'));
        }
        if ($status >= 400) {
            throw new EntropyUnavailable("Request failed with HTTP {$status}.");
        }

        return $body;
    }
}
