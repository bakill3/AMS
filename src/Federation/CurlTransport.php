<?php

declare(strict_types=1);

namespace Deost\Ams\Federation;

/**
 * HTTP to other AMS servers: http or https only, no redirects, no proxy, certificates
 * verified, and the connection goes to the address PeerAddress checked (CURLOPT_RESOLVE),
 * never to a second lookup of the name. A peer's answer is read into memory, so it is
 * capped at $maxBytes whether or not the peer announces its length.
 */
final class CurlTransport implements Transport
{
    /** Far above the largest honest answer (a 500-leaf log page is about 250 KB). */
    public const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;

    private readonly PeerAddress $addresses;

    public function __construct(
        private readonly float $timeoutSeconds = 8.0,
        ?PeerAddress $addresses = null,
        private readonly int $maxBytes = self::MAX_RESPONSE_BYTES,
    ) {
        $this->addresses = $addresses ?? new PeerAddress();
    }

    public function request(string $method, string $url, array $headers = [], string $body = ''): array
    {
        ['host' => $host, 'port' => $port] = self::target($url);
        $pinned = implode(',', array_map(static fn (string $ip): string => str_contains($ip, ':') ? "[{$ip}]" : $ip, $this->addresses->pinAll($host)));
        $handle = curl_init($url);
        if ($handle === false) {
            throw new FederationException('Unable to initialise cURL.');
        }
        $verb = strtoupper($method);
        if ($verb === '') {
            throw new FederationException('An HTTP method is required.');
        }
        // Setting POSTFIELDS at all turns the request into a POST, so only do it with a body.
        if ($body !== '') {
            curl_setopt($handle, CURLOPT_POSTFIELDS, $body);
        }
        // Connect to the checked address; TLS still verifies the certificate for the name.
        // A literal address needs no lookup; it was checked above as it is.
        $resolve = filter_var(trim($host, '[]'), FILTER_VALIDATE_IP) !== false ? [] : ["{$host}:{$port}:{$pinned}"];
        curl_setopt_array($handle, $this->options($verb, $headers, $resolve));

        return $this->exec($handle);
    }

    /**
     * Host and port of a peer URL; anything but http or https to a named host
     * is refused.
     *
     * @return array{host: string, port: int}
     */
    private static function target(string $url): array
    {
        $parts = parse_url($url);
        if (!is_array($parts)) {
            $parts = [];
        }
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        $host = (string) ($parts['host'] ?? '');
        if (!in_array($scheme, ['http', 'https'], true) || $host === '') {
            throw new FederationException('Federation speaks http or https to a named host only.');
        }
        $port = isset($parts['port']) ? (int) $parts['port'] : ($scheme === 'https' ? 443 : 80);

        return ['host' => $host, 'port' => $port];
    }

    /**
     * @param array<string, string> $headers
     * @param list<string>          $resolve CURLOPT_RESOLVE entries
     * @return array<int, mixed>
     */
    private function options(string $verb, array $headers, array $resolve): array
    {
        $lines = ['Accept: application/json'];
        foreach ($headers as $name => $value) {
            $lines[] = "{$name}: {$value}";
        }

        return [
            CURLOPT_CUSTOMREQUEST => $verb === 'GET' ? null : $verb,
            CURLOPT_HTTPHEADER => $lines,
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
            CURLOPT_RESOLVE => $resolve,
            CURLOPT_USERAGENT => 'AMS/2.0 federation (+https://github.com/bakill3/AMS)',
            // Refuses an announced Content-Length above the cap before reading the body.
            CURLOPT_MAXFILESIZE => $this->maxBytes,
        ];
    }

    /**
     * Run the request and read the answer, at most $maxBytes of it.
     *
     * @return array{status: int, body: string}
     */
    private function exec(\CurlHandle $handle): array
    {
        // An unannounced length is counted as it arrives; returning less than was given
        // makes curl abort the transfer.
        $out = '';
        $tooLarge = false;
        curl_setopt($handle, CURLOPT_WRITEFUNCTION, function ($handle, string $data) use (&$out, &$tooLarge): int {
            if (strlen($out) + strlen($data) > $this->maxBytes) {
                $tooLarge = true;

                return 0;
            }
            $out .= $data;

            return strlen($data);
        });
        $ok = curl_exec($handle);
        $status = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        $errno = curl_errno($handle);
        $error = curl_error($handle);
        curl_close($handle);
        if ($tooLarge || $errno === CURLE_FILESIZE_EXCEEDED) {
            throw new FederationException("The other server sent an answer larger than {$this->maxBytes} bytes.");
        }
        if ($ok !== true) {
            throw new FederationException('Could not reach the other server: ' . ($error !== '' ? $error : 'unknown error'));
        }

        return ['status' => $status, 'body' => $out];
    }
}
