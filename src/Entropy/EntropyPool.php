<?php

declare(strict_types=1);

namespace Deost\Ams\Entropy;

/**
 * A Redis-backed reservoir of signed atmospheric noise.
 *
 * random.org has a daily bit quota and a few hundred milliseconds of latency, so
 * AMS fetches noise in signed batches (default 1024 bytes = 32 key seeds), records
 * every batch in the public ledger, and queues references ("serial:chunk") in Redis.
 * LPOP is atomic, so every chunk is handed out exactly once.
 *
 * A browser creating a conversation key asks for a *draw*: it receives the whole
 * signed batch plus the chunk index, verifies random.org's signature itself, and
 * mixes that chunk with its own local randomness. The draw ID is single-use and
 * the server later records which chunk seeded which key epoch.
 *
 * An unsigned provider (ANU QRNG) is handled differently: its chunks are queued as
 * raw bytes, handed to the browser as-is, and never enter the ledger, because there
 * is no receipt anyone could check. The draw names the provider so the client can
 * say "mixed in, not verified".
 *
 * If no provider is reachable or configured, draws fall back to "local": the browser
 * then uses only its own CSPRNG. The key is still fine; the ledger just records that no noise was used.
 */
final class EntropyPool
{
    public const CHUNK_BYTES = 32;
    public const SOURCE_NOISE = RandomOrgSource::NAME;
    public const SOURCE_LOCAL = 'local';

    private const POOL = 'ams:entropy:pool';
    private const STATS = 'ams:entropy:stats';
    private const LOCK = 'ams:entropy:lock';
    private const COOLDOWN = 'ams:entropy:cooldown';
    private const DRAW = 'ams:entropy:draw:';

    public function __construct(
        private readonly \Redis $redis,
        private readonly ?EntropySource $remote,
        private readonly ?EntropyLedger $ledger,
        private readonly int $refillBytes = 1024,
        private readonly int $cooldownSeconds = 120,
    ) {
        if ($refillBytes < self::CHUNK_BYTES || $refillBytes % self::CHUNK_BYTES !== 0) {
            throw new \InvalidArgumentException('refillBytes must be a positive multiple of 32.');
        }
    }

    /**
     * Reserve one chunk of noise for $userId.
     *
     * @return array<string, mixed> what the browser needs to verify and use the noise
     */
    public function draw(int $userId): array
    {
        $ref = $this->redis->lPop(self::POOL);
        if (!is_string($ref) && $this->refill()) {
            $ref = $this->redis->lPop(self::POOL);
        }

        $drawId = bin2hex(random_bytes(16));

        // "raw:<provider>:<base64 chunk>" is an unsigned provider's chunk, carried in the queue itself.
        if (is_string($ref) && str_starts_with($ref, 'raw:')) {
            [, $provider, $chunk] = explode(':', $ref, 3);
            $this->redis->hIncrBy(self::STATS, 'draws_unsigned', 1);
            $this->redis->set(self::DRAW . $drawId, json_encode(['user' => $userId, 'source' => $provider]), ['ex' => 600]);

            return ['draw_id' => $drawId, 'source' => $provider, 'chunk' => $chunk, 'chunk_bytes' => self::CHUNK_BYTES, 'verifiable' => false];
        }

        $batch = null;
        if (is_string($ref) && $this->ledger !== null) {
            [$serial, $index] = array_map('intval', explode(':', $ref, 2));
            $batch = $this->ledger->find($serial);
        }

        if ($batch === null) {
            $this->redis->hIncrBy(self::STATS, 'draws_local', 1);
            $this->redis->set(self::DRAW . $drawId, json_encode(['user' => $userId, 'source' => self::SOURCE_LOCAL]), ['ex' => 600]);

            return ['draw_id' => $drawId, 'source' => self::SOURCE_LOCAL];
        }

        $this->redis->hIncrBy(self::STATS, 'draws_noise', 1);
        $this->redis->set(self::DRAW . $drawId, json_encode([
            'user' => $userId, 'source' => self::SOURCE_NOISE, 'serial' => $batch['serial'], 'index' => $index,
        ]), ['ex' => 600]);

        return [
            'draw_id' => $drawId,
            'source' => self::SOURCE_NOISE,
            'verifiable' => true,
            'serial' => $batch['serial'],
            'index' => $index,
            'chunk_bytes' => self::CHUNK_BYTES,
            'completion_time' => $batch['completion_time'],
            'random' => $batch['random_json'],
            'signature' => $batch['signature'],
        ];
    }

    /**
     * Consume a draw. Returns its provenance, or null if it is unknown, expired,
     * already used, or belongs to someone else.
     *
     * @return array{source: string, serial: int|null, index: int|null}|null
     */
    public function claim(string $drawId, int $userId): ?array
    {
        if (preg_match('/^[0-9a-f]{32}$/', $drawId) !== 1) {
            return null;
        }

        $result = $this->redis->multi()->get(self::DRAW . $drawId)->del(self::DRAW . $drawId)->exec();
        $raw = is_array($result) ? ($result[0] ?? false) : false;
        $draw = is_string($raw) ? json_decode($raw, true) : null;

        if (!is_array($draw) || ($draw['user'] ?? null) !== $userId) {
            return null;
        }

        return [
            'source' => (string) $draw['source'],
            'serial' => isset($draw['serial']) ? (int) $draw['serial'] : null,
            'index' => isset($draw['index']) ? (int) $draw['index'] : null,
        ];
    }

    /** Fetch a fresh batch from the first provider that answers. Returns true when chunks were added. */
    public function refill(): bool
    {
        if ($this->remote === null || $this->ledger === null || $this->redis->exists(self::COOLDOWN)) {
            return false;
        }
        if (!$this->redis->set(self::LOCK, '1', ['nx', 'ex' => 15])) {
            return false;
        }

        try {
            $batch = $this->remote->fetch($this->refillBytes);
            $chunks = intdiv(strlen($batch->bytes), self::CHUNK_BYTES);
            if ($batch->signed) {
                $this->ledger->store($batch, $chunks);
                $this->redis->rPush(self::POOL, ...array_map(static fn (int $i) => "{$batch->serial}:{$i}", range(0, $chunks - 1)));
            } else {
                $this->redis->rPush(self::POOL, ...array_map(
                    static fn (int $i) => "raw:{$batch->provider}:" . base64_encode(substr($batch->bytes, $i * self::CHUNK_BYTES, self::CHUNK_BYTES)),
                    range(0, $chunks - 1),
                ));
            }

            $this->redis->hIncrBy(self::STATS, 'refills', 1);
            $this->redis->hIncrBy(self::STATS, 'noise_bytes', strlen($batch->bytes));
            $this->redis->hMSet(self::STATS, array_filter([
                'last_refill_at' => time(),
                'last_provider' => $batch->provider,
                'last_serial' => $batch->signed ? $batch->serial : null,
                'bits_left' => $batch->bitsLeft,
                'requests_left' => $batch->requestsLeft,
                'last_error' => '',
            ], static fn ($v) => $v !== null));

            return true;
        } catch (EntropyUnavailable $e) {
            $this->redis->set(self::COOLDOWN, '1', ['ex' => $this->cooldownSeconds]);
            $this->redis->hMSet(self::STATS, ['last_error' => $e->getMessage(), 'last_error_at' => time()]);
            error_log('[ams] entropy refill failed: ' . $e->getMessage());

            return false;
        } finally {
            $this->redis->del(self::LOCK);
        }
    }

    /** Top the pool up when it is running low. */
    public function ensureMinimum(int $chunks = 4): void
    {
        if ($this->redis->lLen(self::POOL) < $chunks) {
            $this->refill();
        }
    }

    /** @return array<string, mixed> */
    public function stats(): array
    {
        $stats = $this->redis->hGetAll(self::STATS) ?: [];
        $int = static fn (string $k): ?int => isset($stats[$k]) && $stats[$k] !== '' ? (int) $stats[$k] : null;

        return [
            'configured' => $this->remote !== null,
            'cooling_down' => $this->remote !== null && (bool) $this->redis->exists(self::COOLDOWN),
            'pool_keys' => (int) $this->redis->lLen(self::POOL),
            'keys_from_noise' => $int('draws_noise') ?? 0,
            'keys_from_unsigned' => $int('draws_unsigned') ?? 0,
            'keys_from_local' => $int('draws_local') ?? 0,
            'noise_bytes' => $int('noise_bytes') ?? 0,
            'refills' => $int('refills') ?? 0,
            'last_serial' => $int('last_serial'),
            'bits_left' => $int('bits_left'),
            'requests_left' => $int('requests_left'),
            'last_refill_at' => $int('last_refill_at'),
            'last_provider' => ($stats['last_provider'] ?? '') !== '' ? $stats['last_provider'] : null,
            'last_error' => ($stats['last_error'] ?? '') !== '' ? $stats['last_error'] : null,
            'providers' => $this->remote instanceof FailoverSource ? $this->remote->health() : [],
        ];
    }

    /** Remove all pool state (used by tests). */
    public function flush(): void
    {
        $this->redis->del(self::POOL, self::STATS, self::LOCK, self::COOLDOWN);
    }
}
