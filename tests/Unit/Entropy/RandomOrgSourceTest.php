<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Unit\Entropy;

use Deost\Ams\Entropy\EntropyUnavailable;
use Deost\Ams\Entropy\HttpTransport;
use Deost\Ams\Entropy\RandomOrgSource;
use PHPUnit\Framework\TestCase;

final class RandomOrgSourceTest extends TestCase
{
    public function testRequestsASignedBlobWithACommitment(): void
    {
        $bytes = random_bytes(64);
        $random = [
            'method' => 'generateSignedBlobs',
            'hashedApiKey' => 'abc',
            'n' => 1,
            'size' => 512,
            'format' => 'base64',
            'data' => [base64_encode($bytes)],
            'userData' => ['app' => 'AMS', 'purpose' => 'conversation key seeds', 'chunk_bytes' => 32],
            'completionTime' => '2026-12-01 12:00:00Z',
            'serialNumber' => 41,
        ];
        $transport = new FakeTransport(json_encode([
            'jsonrpc' => '2.0',
            'result' => ['random' => $random, 'signature' => 'c2ln', 'bitsLeft' => 249488, 'requestsLeft' => 999],
            'id' => 1,
        ], JSON_UNESCAPED_SLASHES));

        $batch = (new RandomOrgSource('test-key', $transport))->fetch(64);

        self::assertSame($bytes, $batch->bytes);
        self::assertSame(41, $batch->serial);
        self::assertSame('c2ln', $batch->signature);
        self::assertSame(json_encode($random, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), $batch->randomJson, 'The signed object is stored exactly as random.org serialised it.');
        self::assertStringNotContainsString('\/', $batch->randomJson);
        self::assertSame(249488, $batch->bitsLeft);

        self::assertSame('generateSignedBlobs', $transport->payload['method']);
        self::assertSame(512, $transport->payload['params']['size'], 'size is expressed in bits');
        self::assertSame('AMS', $transport->payload['params']['userData']['app']);
    }

    public function testApiErrorsBecomeEntropyUnavailable(): void
    {
        $transport = new FakeTransport('{"jsonrpc":"2.0","error":{"code":401,"message":"The API key you specified does not exist"}}');

        $this->expectException(EntropyUnavailable::class);
        $this->expectExceptionMessage('does not exist');
        (new RandomOrgSource('bad-key', $transport))->fetch(32);
    }

    public function testRejectsPayloadsOfTheWrongLength(): void
    {
        $transport = new FakeTransport(json_encode(['result' => ['random' => ['data' => [base64_encode(random_bytes(16))], 'serialNumber' => 1], 'signature' => 'x']]));

        $this->expectException(EntropyUnavailable::class);
        (new RandomOrgSource('k', $transport))->fetch(32);
    }

    public function testRejectsUnsignedResponses(): void
    {
        $transport = new FakeTransport(json_encode(['result' => ['random' => ['data' => [base64_encode(random_bytes(32))], 'serialNumber' => 1]]]));

        $this->expectException(EntropyUnavailable::class);
        (new RandomOrgSource('k', $transport))->fetch(32);
    }

    public function testRejectsGarbage(): void
    {
        $this->expectException(EntropyUnavailable::class);
        (new RandomOrgSource('k', new FakeTransport('<html>oops</html>')))->fetch(32);
    }
}

final class FakeTransport implements HttpTransport
{
    /** @var array<string, mixed> */
    public array $payload = [];

    public function __construct(private readonly string $response)
    {
    }

    public function postRaw(string $url, array $payload, float $timeoutSeconds): string
    {
        $this->payload = $payload;

        return $this->response;
    }

    public function getRaw(string $url, float $timeoutSeconds, array $headers = []): string
    {
        return $this->response;
    }
}
