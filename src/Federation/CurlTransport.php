<?php

declare(strict_types=1);

namespace Deost\Ams\Federation;

final class CurlTransport implements Transport
{
    public function __construct(private readonly float $timeoutSeconds = 8.0)
    {
    }

    public function request(string $method, string $url, array $headers = [], string $body = ''): array
    {
        $handle = curl_init($url);
        if ($handle === false) {
            throw new FederationException('Unable to initialise cURL.');
        }
        $verb = strtoupper($method);
        if ($verb === '') {
            throw new FederationException('An HTTP method is required.');
        }
        $lines = ['Accept: application/json'];
        foreach ($headers as $name => $value) {
            $lines[] = "{$name}: {$value}";
        }
        // Setting POSTFIELDS at all turns the request into a POST, so only do it with a body.
        if ($body !== '') {
            curl_setopt($handle, CURLOPT_POSTFIELDS, $body);
        }
        curl_setopt_array($handle, [
            CURLOPT_CUSTOMREQUEST => $verb === 'GET' ? null : $verb,
            CURLOPT_HTTPHEADER => $lines,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT_MS => (int) ($this->timeoutSeconds * 1000),
            CURLOPT_TIMEOUT_MS => (int) ($this->timeoutSeconds * 1000),
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_USERAGENT => 'AMS/2.0 federation (+https://github.com/bakill3/AMS)',
        ]);
        $out = curl_exec($handle);
        $status = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        $error = curl_error($handle);
        curl_close($handle);
        if (!is_string($out)) {
            throw new FederationException('Could not reach the other server: ' . ($error !== '' ? $error : 'unknown error'));
        }

        return ['status' => $status, 'body' => $out];
    }
}
