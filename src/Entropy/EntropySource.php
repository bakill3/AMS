<?php

declare(strict_types=1);

namespace Deost\Ams\Entropy;

interface EntropySource
{
    /** Short stable id, shown in the ledger and recorded as a key's source. */
    public function name(): string;

    /**
     * Fetch exactly $bytes bytes of entropy.
     *
     * @throws EntropyUnavailable
     */
    public function fetch(int $bytes): EntropyBatch;
}
