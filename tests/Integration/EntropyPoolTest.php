<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\Entropy\EntropyBatch;
use Deost\Ams\Entropy\EntropyLedger;
use Deost\Ams\Entropy\EntropyPool;
use Deost\Ams\Entropy\EntropySource;
use Deost\Ams\Entropy\EntropyUnavailable;

final class EntropyPoolTest extends IntegrationTestCase
{
    private \Redis $redis;
    private EntropyLedger $ledger;

    protected function setUp(): void
    {
        $app = $this->appWithDatabase();
        $this->redis = $app->redis();
        $this->ledger = $app->ledger();
        (new EntropyPool($this->redis, null, null))->flush();
        $this->redis->del('ams:entropy:pool');
    }

    protected function tearDown(): void
    {
        (new EntropyPool($this->redis, null, null))->flush();
    }

    public function testDrawsCarryTheSignedBatchAndAreSingleUse(): void
    {
        $source = new FakeSignedSource();
        $pool = new EntropyPool($this->redis, $source, $this->ledger, refillBytes: 128);

        $draws = array_map(static fn () => $pool->draw(7), range(1, 4));

        self::assertSame(1, $source->calls, 'Four draws come from one 128-byte batch.');
        foreach ($draws as $i => $draw) {
            self::assertSame(EntropyPool::SOURCE_NOISE, $draw['source']);
            self::assertSame($source->serial, $draw['serial']);
            self::assertSame($i, $draw['index']);
            self::assertSame($source->randomJson, $draw['random'], 'Browsers receive the exact signed JSON.');
        }

        $claimed = $pool->claim($draws[0]['draw_id'], 7);
        self::assertSame(['source' => EntropyPool::SOURCE_NOISE, 'serial' => $source->serial, 'index' => 0], $claimed);
        self::assertNull($pool->claim($draws[0]['draw_id'], 7), 'A draw can only be used once.');
        self::assertNull($pool->claim($draws[1]['draw_id'], 8), 'A draw belongs to the user who made it.');
        self::assertNull($pool->claim('not-a-draw', 7));

        self::assertNotNull($this->ledger->find($source->serial), 'Every batch is recorded in the public ledger.');
    }

    public function testFallsBackToLocalAndBacksOff(): void
    {
        $source = new FakeSignedSource(fail: true);
        $pool = new EntropyPool($this->redis, $source, $this->ledger, refillBytes: 64);

        self::assertSame(EntropyPool::SOURCE_LOCAL, $pool->draw(1)['source']);
        self::assertSame(EntropyPool::SOURCE_LOCAL, $pool->draw(1)['source']);
        self::assertSame(1, $source->calls, 'After a failure the pool cools down instead of hammering random.org.');

        $stats = $pool->stats();
        self::assertTrue($stats['cooling_down']);
        self::assertSame('random.org is down', $stats['last_error']);
        self::assertSame(2, $stats['keys_from_local']);
    }

    public function testUnsignedProvidersAreMixedInButNeverLedgered(): void
    {
        $this->appWithDatabase();
        (new EntropyPool($this->redis, null, null))->flush();
        $before = $this->ledger->summary()['batches'];
        $pool = new EntropyPool($this->redis, new FakeUnsignedSource(), $this->ledger, refillBytes: 64);

        $draw = $pool->draw(1);
        self::assertSame('anu-qrng', $draw['source']);
        self::assertFalse($draw['verifiable']);
        self::assertSame(32, strlen((string) base64_decode($draw['chunk'], true)), 'the chunk travels with the draw');
        self::assertArrayNotHasKey('signature', $draw);
        self::assertSame($before, $this->ledger->summary()['batches'], 'nothing unsigned enters the ledger');

        $claimed = $pool->claim($draw['draw_id'], 1);
        self::assertNotNull($claimed);
        self::assertSame('anu-qrng', $claimed['source']);
        self::assertNull($claimed['serial'] ?? null);
        self::assertSame(1, $pool->stats()['keys_from_unsigned']);
    }

    public function testWorksWithoutAnyRemoteSource(): void
    {
        $pool = new EntropyPool($this->redis, null, $this->ledger);
        $draw = $pool->draw(1);

        self::assertSame(EntropyPool::SOURCE_LOCAL, $draw['source']);
        self::assertSame(['source' => 'local', 'serial' => null, 'index' => null], $pool->claim($draw['draw_id'], 1));
        self::assertFalse($pool->stats()['configured']);
    }
}

final class FakeUnsignedSource implements EntropySource
{
    public function name(): string
    {
        return 'anu-qrng';
    }

    public function fetch(int $bytes): EntropyBatch
    {
        return new EntropyBatch(random_bytes($bytes), 0, '{}', '', '2026-12-01 00:00:00Z', provider: 'anu-qrng', signed: false);
    }
}

final class FakeSignedSource implements EntropySource
{
    public int $calls = 0;
    public int $serial;
    public string $randomJson = '';

    public function __construct(private readonly bool $fail = false)
    {
        $this->serial = random_int(1_000_000, 9_000_000_000);
    }


    public function name(): string
    {
        return 'random.org';

    }
    public function fetch(int $bytes): EntropyBatch
    {
        $this->calls++;
        if ($this->fail) {
            throw new EntropyUnavailable('random.org is down');
        }
        $data = random_bytes($bytes);
        $this->randomJson = json_encode(['method' => 'generateSignedBlobs', 'data' => [base64_encode($data)], 'userData' => ['app' => 'AMS'], 'serialNumber' => $this->serial]);

        return new EntropyBatch($data, $this->serial, $this->randomJson, 'c2ln', '2026-12-01 00:00:00Z', 249000, 900);
    }
}
