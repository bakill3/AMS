<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Unit\Entropy;

use Deost\Ams\Entropy\AnuQrngSource;
use Deost\Ams\Entropy\EntropyBatch;
use Deost\Ams\Entropy\EntropySource;
use Deost\Ams\Entropy\EntropyUnavailable;
use Deost\Ams\Entropy\FailoverSource;
use Deost\Ams\Entropy\HttpTransport;
use Deost\Ams\Support\Env;
use PHPUnit\Framework\TestCase;

final class FailoverSourceTest extends TestCase
{
    private \Redis $redis;

    protected function setUp(): void
    {
        $this->redis = new \Redis();
        try {
            $this->redis->connect(Env::get('REDIS_HOST', '127.0.0.1') ?? '127.0.0.1', Env::int('REDIS_PORT', 6379), 1.0);
        } catch (\RedisException) {
            self::markTestSkipped('Redis is not reachable.');
        }
    }

    public function testFallsThroughToTheNextProviderAndRemembersTheFailure(): void
    {
        $down = new ScriptedSource('down', fn () => throw new EntropyUnavailable('timeout'));
        $up = new ScriptedSource('up', fn () => new EntropyBatch(random_bytes(64), 0, '{}', '', 'now', provider: 'up', signed: false));
        $source = new FailoverSource($this->redis, [$down, $up], cooldownSeconds: 60);
        $source->flush();

        $batch = $source->fetch(64);
        self::assertSame('up', $batch->provider);
        self::assertSame(1, $down->calls);

        // The failed provider sits out; the second fetch does not even ask it.
        $source->fetch(64);
        self::assertSame(1, $down->calls);
        self::assertSame(2, $up->calls);

        $health = $source->health();
        self::assertSame(['down', 'up'], array_column($health, 'name'));
        self::assertFalse($health[0]['healthy']);
        self::assertTrue($health[0]['cooling_down']);
        self::assertSame('timeout', $health[0]['error']);
        self::assertTrue($health[1]['healthy']);
        $source->flush();
    }

    public function testReportsEveryProviderWhenAllFail(): void
    {
        $a = new ScriptedSource('a', fn () => throw new EntropyUnavailable('nope'));
        $b = new ScriptedSource('b', fn () => throw new EntropyUnavailable('also nope'));
        $source = new FailoverSource($this->redis, [$a, $b], cooldownSeconds: 60);
        $source->flush();

        try {
            $source->fetch(32);
            self::fail('expected EntropyUnavailable');
        } catch (EntropyUnavailable $e) {
            self::assertStringContainsString('a: nope', $e->getMessage());
            self::assertStringContainsString('b: also nope', $e->getMessage());
        }
        $source->flush();
    }

    public function testAnuBytesAreUnsignedAndCheckedForShape(): void
    {
        $bytes = array_values(unpack('C*', random_bytes(32)));
        $transport = new ScriptedTransport(json_encode(['success' => true, 'type' => 'uint8', 'length' => 32, 'data' => $bytes]));
        $batch = (new AnuQrngSource('k', $transport))->fetch(32);

        self::assertFalse($batch->signed);
        self::assertSame(AnuQrngSource::NAME, $batch->provider);
        self::assertSame('', $batch->signature);
        self::assertSame(implode('', array_map('chr', $bytes)), $batch->bytes);
        self::assertContains('x-api-key: k', $transport->headers);

        $this->expectException(EntropyUnavailable::class);
        (new AnuQrngSource('k', new ScriptedTransport(json_encode(['success' => true, 'data' => [1, 2, 3]]))))->fetch(32);
    }

    public function testAnuErrorsAndGarbageAreUnavailable(): void
    {
        $this->expectException(EntropyUnavailable::class);
        (new AnuQrngSource('k', new ScriptedTransport(json_encode(['success' => false, 'message' => 'quota']))))->fetch(32);
    }
}

final class ScriptedSource implements EntropySource
{
    public int $calls = 0;

    /** @param \Closure(): EntropyBatch $script */
    public function __construct(private readonly string $name, private readonly \Closure $script)
    {
    }

    public function name(): string
    {
        return $this->name;
    }

    public function fetch(int $bytes): EntropyBatch
    {
        $this->calls++;

        return ($this->script)();
    }
}

final class ScriptedTransport implements HttpTransport
{
    /** @var list<string> */
    public array $headers = [];

    public function __construct(private readonly string $response)
    {
    }

    public function postRaw(string $url, array $payload, float $timeoutSeconds): string
    {
        return $this->response;
    }

    public function getRaw(string $url, float $timeoutSeconds, array $headers = []): string
    {
        $this->headers = $headers;

        return $this->response;
    }
}
