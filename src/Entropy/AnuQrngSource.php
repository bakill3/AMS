<?php

declare(strict_types=1);

namespace Deost\Ams\Entropy;

/**
 * Random bytes from the ANU Quantum Numbers API (vacuum fluctuations measured at the
 * Australian National University).
 *
 * Unlike random.org, ANU does not sign its responses. The bytes still get mixed into a
 * key with the browser's own randomness, but nobody can later check where they came
 * from, so they never enter the public ledger and the client labels them as unverified.
 *
 * @see https://quantumnumbers.anu.edu.au/documentation
 */
final class AnuQrngSource implements EntropySource
{
    public const NAME = 'anu-qrng';
    public const ENDPOINT = 'https://api.quantumnumbers.anu.edu.au';
    private const MAX_BYTES = 1024;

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
        if ($bytes < 1 || $bytes > self::MAX_BYTES) {
            throw new \InvalidArgumentException('ANU QRNG returns between 1 and 1024 bytes per request.');
        }

        $raw = $this->http->getRaw(self::ENDPOINT . "?length={$bytes}&type=uint8", $this->timeoutSeconds, ['x-api-key: ' . $this->apiKey]);

        $response = json_decode($raw, true);
        if (!is_array($response)) {
            throw new EntropyUnavailable('ANU QRNG returned invalid JSON.');
        }
        if (($response['success'] ?? false) !== true) {
            $message = is_string($response['message'] ?? null) ? $response['message'] : 'unknown error';
            throw new EntropyUnavailable('ANU QRNG: ' . $message);
        }

        $data = $response['data'] ?? null;
        if (!is_array($data) || count($data) !== $bytes) {
            throw new EntropyUnavailable('ANU QRNG returned an unexpected payload.');
        }
        $out = '';
        foreach ($data as $v) {
            if (!is_int($v) || $v < 0 || $v > 255) {
                throw new EntropyUnavailable('ANU QRNG returned an unexpected payload.');
            }
            $out .= chr($v);
        }

        return new EntropyBatch(
            $out,
            0,
            json_encode($response, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
            '',
            gmdate('Y-m-d H:i:s\Z'),
            provider: self::NAME,
            signed: false,
        );
    }
}
