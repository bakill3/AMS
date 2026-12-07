<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Unit\Transparency;

use Deost\Ams\Transparency\MerkleTree;
use PHPUnit\Framework\TestCase;

/**
 * RFC 9162 Merkle proofs, checked exhaustively for every leaf and every pair of tree sizes.
 */
final class MerkleTreeTest extends TestCase
{
    /** @return list<string> */
    private static function leaves(int $n): array
    {
        return array_map(static fn (int $i) => MerkleTree::leafHash("entry-{$i}"), range(0, $n - 1));
    }

    public function testKnownRootsMatchTheSpecification(): void
    {
        self::assertSame(hash('sha256', ''), bin2hex(MerkleTree::root([])));
        $leaves = self::leaves(3);
        self::assertSame(
            bin2hex(MerkleTree::nodeHash(MerkleTree::nodeHash($leaves[0], $leaves[1]), $leaves[2])),
            bin2hex(MerkleTree::root($leaves)),
        );
    }

    public function testACompactRangeRebuildsEveryRoot(): void
    {
        $leaves = self::leaves(70);
        $frontier = [];
        self::assertSame(bin2hex(MerkleTree::root([])), bin2hex(MerkleTree::compactRoot($frontier)));
        foreach ($leaves as $i => $leaf) {
            $frontier = MerkleTree::compactAppend($frontier, $i, $leaf);
            self::assertSame(bin2hex(MerkleTree::root(array_slice($leaves, 0, $i + 1))), bin2hex(MerkleTree::compactRoot($frontier)), 'size ' . ($i + 1));
            self::assertLessThanOrEqual(7, count($frontier));
        }
    }

    public function testEveryInclusionProofVerifies(): void
    {
        for ($n = 1; $n <= 33; $n++) {
            $leaves = self::leaves($n);
            $root = MerkleTree::root($leaves);
            for ($i = 0; $i < $n; $i++) {
                $proof = MerkleTree::inclusionProof($i, $leaves);
                self::assertTrue(MerkleTree::verifyInclusion($leaves[$i], $i, $n, $proof, $root), "leaf {$i} of {$n}");
                if ($n > 1) {
                    self::assertFalse(MerkleTree::verifyInclusion($leaves[($i + 1) % $n], $i, $n, $proof, $root), "wrong leaf {$i} of {$n}");
                }
            }
        }
    }

    public function testEveryConsistencyProofVerifiesAndForgeriesFail(): void
    {
        for ($second = 1; $second <= 33; $second++) {
            $leaves = self::leaves($second);
            $secondRoot = MerkleTree::root($leaves);
            for ($first = 1; $first <= $second; $first++) {
                $firstRoot = MerkleTree::root(array_slice($leaves, 0, $first));
                $proof = MerkleTree::consistencyProof($first, $leaves);
                self::assertTrue(MerkleTree::verifyConsistency($first, $second, $firstRoot, $secondRoot, $proof), "{$first} -> {$second}");

                if ($first < $second) {
                    $rewritten = $leaves;
                    $rewritten[0] = MerkleTree::leafHash('rewritten history');
                    self::assertFalse(
                        MerkleTree::verifyConsistency($first, $second, MerkleTree::root(array_slice($rewritten, 0, $first)), $secondRoot, $proof),
                        "rewritten history {$first} -> {$second}",
                    );
                }
            }
        }
    }
}
