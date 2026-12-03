<?php

declare(strict_types=1);

namespace Deost\Ams\Entropy;

/**
 * One batch of random bytes from an outside provider, with whatever receipt it gave.
 *
 * A signed batch (random.org) carries a serial number and an RSA signature and goes
 * into the public ledger. An unsigned one (ANU QRNG) carries only the raw response:
 * it is mixed into keys but nobody can audit it, and the client says so.
 */
final class EntropyBatch
{
    public function __construct(
        public readonly string $bytes,
        public readonly int $serial,
        /** The signed "random" object, byte-for-byte as random.org serialised it; the raw response for unsigned providers. */
        public readonly string $randomJson,
        /** Base64 RSA (SHA-512, PKCS #1) signature by random.org over $randomJson; empty when unsigned. */
        public readonly string $signature,
        public readonly string $completionTime,
        public readonly ?int $bitsLeft = null,
        public readonly ?int $requestsLeft = null,
        public readonly string $provider = RandomOrgSource::NAME,
        public readonly bool $signed = true,
    ) {
    }
}
