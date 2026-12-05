<?php

declare(strict_types=1);

namespace Deost\Ams\Federation;

/**
 * HTTP to other AMS servers: http or https only, no redirects, no proxy, certificates
 * verified, and the connection goes to the address PeerAddress checked (CURLOPT_RESOLVE),
 * never to a second lookup of the name.
 */
final class CurlTransport implements Transport
{
    private readonly PeerAddress $addresses;

    public function __construct(private readonly float $timeoutSeconds = 8.0, ?PeerAddress $addresses = null)
    {
        $this->addresses = $addresses ?? new PeerAddress();
    }

    public function request(string $method, string $url, array $headers = [], string $body = ''): array
    {
        $parts = parse_url($url);
        $scheme = is_array($parts) ? strtolower((string) ($parts['scheme'] ?? '')) : '';
        $host = is_array($parts) ? (string) ($parts['host'] ?? '') : '';
        if (!in_array($scheme, ['http', 'https'], true) || $host === '') {
            throw new FederationException('Federation speaks http or https to a named host only.');
        }
        $port = is_array($parts) && isset($parts['port']) ? (int) $parts['port'] : ($scheme === 'https' ? 443 : 80);
        $pinned = implode(',', array_map(static fn (string $ip): string => str_contains($ip, ':') ? "[{$ip}]" : $ip, $this->addresses->pinAll($host)));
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
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            // An http_proxy in the environment would make the proxy resolve the name.
            CURLOPT_PROXY => '',
            CURLOPT_NOPROXY => '*',
            // Connect to the checked address; TLS still verifies the certificate for the name.
            // A literal address needs no lookup; it was checked above as it is.
            CURLOPT_RESOLVE => filter_var(trim($host, '[]'), FILTER_VALIDATE_IP) !== false ? [] : ["{$host}:{$port}:{$pinned}"],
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
