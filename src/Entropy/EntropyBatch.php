<?php

declare(strict_types=1);

namespace Deost\Ams\Entropy;

/**
 * One batch of true random bytes from random.org, with its signed receipt.
 */
final class EntropyBatch
{
    public function __construct(
        public readonly string $bytes,
        public readonly int $serial,
        /** The signed "random" object, byte-for-byte as random.org serialised it. */
        public readonly string $randomJson,
        /** Base64 RSA (SHA-512, PKCS #1) signature by random.org over $randomJson. */
        public readonly string $signature,
        public readonly string $completionTime,
        public readonly ?int $bitsLeft = null,
        public readonly ?int $requestsLeft = null,
    ) {
    }
}
