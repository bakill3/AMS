<?php

declare(strict_types=1);

namespace Deost\Ams\Entropy;

/**
 * Tries each configured provider in order and remembers how each one is doing.
 *
 * A provider that failed sits out for a cooldown so one outage does not add its
 * timeout to every refill. Health is kept in Redis, so every web worker and the
 * entropy inspector see the same picture.
 */
final class FailoverSource implements EntropySource
{
    private const HEALTH = 'ams:entropy:health:';
    private const COOLDOWN = 'ams:entropy:provider-cooldown:';

    /** @param list<EntropySource> $sources in order of preference */
    public function __construct(
        private readonly \Redis $redis,
        private readonly array $sources,
        private readonly int $cooldownSeconds = 300,
    ) {
        if ($sources === []) {
            throw new \InvalidArgumentException('FailoverSource needs at least one provider.');
        }
    }

    public function name(): string
    {
        return 'failover';
    }

    /** @return list<string> */
    public function names(): array
    {
        return array_map(static fn (EntropySource $s): string => $s->name(), $this->sources);
    }

    public function fetch(int $bytes): EntropyBatch
    {
        $errors = [];
        foreach ($this->sources as $source) {
            $name = $source->name();
            if ($this->redis->exists(self::COOLDOWN . $name)) {
                $errors[] = "{$name}: cooling down";
                continue;
            }
            try {
                $batch = $source->fetch($bytes);
                $this->redis->hMSet(self::HEALTH . $name, ['ok_at' => time(), 'failures' => 0, 'error' => '']);

                return $batch;
            } catch (EntropyUnavailable $e) {
                $this->redis->hMSet(self::HEALTH . $name, ['error' => $e->getMessage(), 'error_at' => time()]);
                $this->redis->hIncrBy(self::HEALTH . $name, 'failures', 1);
                $this->redis->set(self::COOLDOWN . $name, '1', ['ex' => $this->cooldownSeconds]);
                $errors[] = "{$name}: " . $e->getMessage();
            }
        }

        throw new EntropyUnavailable('No entropy provider answered (' . implode('; ', $errors) . ').');
    }

    /**
     * One row per provider, in preference order.
     *
     * @return list<array{name: string, signed: bool, healthy: bool, cooling_down: bool, failures: int, ok_at: int|null, error: string|null, error_at: int|null}>
     */
    public function health(): array
    {
        $rows = [];
        foreach ($this->sources as $source) {
            $name = $source->name();
            $h = $this->redis->hGetAll(self::HEALTH . $name) ?: [];
            $int = static fn (string $k): ?int => isset($h[$k]) && $h[$k] !== '' ? (int) $h[$k] : null;
            $cooling = (bool) $this->redis->exists(self::COOLDOWN . $name);
            $rows[] = [
                'name' => $name,
                'signed' => $name === RandomOrgSource::NAME,
                'healthy' => !$cooling && ($h['error'] ?? '') === '',
                'cooling_down' => $cooling,
                'failures' => $int('failures') ?? 0,
                'ok_at' => $int('ok_at'),
                'error' => ($h['error'] ?? '') !== '' ? $h['error'] : null,
                'error_at' => $int('error_at'),
            ];
        }

        return $rows;
    }

    /** Forget all health state (used by tests). */
    public function flush(): void
    {
        foreach ($this->sources as $source) {
            $this->redis->del(self::HEALTH . $source->name(), self::COOLDOWN . $source->name());
        }
    }
}
