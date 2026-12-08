<?php

declare(strict_types=1);

namespace Deost\Ams\Entropy;

/**
 * True random bytes from random.org's Signed API, generated from atmospheric noise
 * (radio receivers tuned between stations).
 *
 * Every response carries a serial number and an RSA signature by random.org over the
 * exact "random" object. AMS keeps both, so anyone can later prove that a key's
 * entropy was genuine random.org output, issued once, and never cherry-picked.
 *
 * @see https://api.random.org/json-rpc/4/signed
 * @see https://api.random.org/signatures
 */
final class RandomOrgSource implements EntropySource
{
    public const NAME = 'random.org';
    public const ENDPOINT = 'https://api.random.org/json-rpc/4/invoke';

    public function __construct(
        #[\SensitiveParameter] private readonly string $apiKey,
        private readonly HttpTransport $http,
        private readonly float $timeoutSeconds = 5.0,
    ) {
    }

    public function name(): string
    {
        return self::NAME;
    }

    public function fetch(int $bytes): EntropyBatch
    {
        if ($bytes < 1 || $bytes > 131072) {
            throw new \InvalidArgumentException('random.org blobs must be between 1 and 131072 bytes.');
        }

        return self::batch($this->request($bytes), $bytes);
    }

    /**
     * One generateSignedBlobs call, decoded; an API error becomes EntropyUnavailable.
     *
     * @return array<mixed>
     */
    private function request(int $bytes): array
    {
        $raw = $this->http->postRaw(self::ENDPOINT, [
            'jsonrpc' => '2.0',
            'method' => 'generateSignedBlobs',
            'params' => [
                'apiKey' => $this->apiKey,
                'n' => 1,
                'size' => $bytes * 8,
                'format' => 'base64',
                // Signed commitment: these values were requested for AMS key seeding.
                'userData' => ['app' => 'AMS', 'purpose' => 'conversation key seeds', 'chunk_bytes' => 32],
            ],
            'id' => random_int(1, PHP_INT_MAX),
        ], $this->timeoutSeconds);

        $response = json_decode($raw, true);
        if (!is_array($response)) {
            throw new EntropyUnavailable('random.org returned invalid JSON.');
        }
        if (isset($response['error'])) {
            $message = is_array($response['error']) ? ($response['error']['message'] ?? 'unknown error') : 'unknown error';
            throw new EntropyUnavailable('random.org: ' . $message);
        }

        return $response;
    }

    /**
     * The signed blob in a successful response, exactly $bytes long, with what a client
     * needs to check random.org's signature over it.
     *
     * @param array<mixed> $response
     */
    private static function batch(array $response, int $bytes): EntropyBatch
    {
        $result = $response['result'] ?? null;
        $random = is_array($result) ? ($result['random'] ?? null) : null;
        $blob = is_array($random) ? ($random['data'][0] ?? null) : null;
        $data = is_string($blob) ? base64_decode($blob, true) : false;

        if (!is_array($random) || $data === false || strlen($data) !== $bytes || !is_string($result['signature'] ?? null)) {
            throw new EntropyUnavailable('random.org returned an unexpected payload.');
        }

        // random.org signs the object serialised without escaped slashes, which is also
        // exactly what JSON.stringify produces in the browser.
        $randomJson = json_encode($random, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);

        return new EntropyBatch(
            $data,
            (int) $random['serialNumber'],
            $randomJson,
            $result['signature'],
            (string) ($random['completionTime'] ?? ''),
            isset($result['bitsLeft']) ? (int) $result['bitsLeft'] : null,
            isset($result['requestsLeft']) ? (int) $result['requestsLeft'] : null,
        );
    }
}
