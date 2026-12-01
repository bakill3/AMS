<?php

declare(strict_types=1);

namespace Deost\Ams\Entropy;

interface EntropySource
{
    /**
     * Fetch exactly $bytes bytes of entropy.
     *
     * @throws EntropyUnavailable
     */
    public function fetch(int $bytes): EntropyBatch;
}
