<?php

declare(strict_types=1);

namespace Deost\Ams\Mls;

/**
 * Whether this server still takes history blobs sealed the old way, to the account
 * X25519 key only (crypto_box_seal). Set with CLASSICAL_SEALS. Browsers from this
 * version on seal history with the hybrid post-quantum seal (HPKE with X-Wing,
 * core/src/pq_seal.rs); a classical blob can only come from a tab still running an
 * older client.
 *
 *  - allow:  classical history blobs are stored and handed over, and browsers open
 *            them. The default, so history from a tab that has not reloaded since the
 *            upgrade is not lost.
 *  - refuse: a classical history blob is refused on upload, one still queued is
 *            dropped instead of handed over, and browsers are told to refuse them.
 *
 * The server cannot open a blob. It only reads the eight-byte header the browser
 * writes; the browser checks that a blob labelled hybrid really opens as hybrid.
 * Backups never pass through the server, so this does not apply to them.
 */
enum SealPolicy: string
{
    case Allow = 'allow';
    case Refuse = 'refuse';

    /** "AMS-PQ" ‖ version 1 ‖ purpose 1 (device history). Mirrors pq_seal.rs. */
    public const HYBRID_HISTORY_HEADER = "AMS-PQ\x01\x01";

    public static function fromEnv(?string $value): self
    {
        $value = strtolower(trim((string) $value));
        if ($value === '') {
            return self::Allow;
        }

        return self::tryFrom($value)
            ?? throw new \InvalidArgumentException("CLASSICAL_SEALS must be allow or refuse, not \"$value\".");
    }

    public function acceptsClassical(): bool
    {
        return $this === self::Allow;
    }

    /** True if the raw blob carries the hybrid history header (not that it opens). */
    public static function labelledHybridHistory(string $raw): bool
    {
        return str_starts_with($raw, self::HYBRID_HISTORY_HEADER);
    }
}
