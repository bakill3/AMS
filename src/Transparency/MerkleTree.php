<?php

declare(strict_types=1);

namespace Deost\Ams\Transparency;

/**
 * Merkle tree hashing and proofs, exactly as specified by RFC 9162 (Certificate
 * Transparency 2.0), sections 2.1.1 - 2.1.4. public/assets/transparency.js implements
 * the two verification algorithms identically for the browser.
 */
final class MerkleTree
{
    public static function leafHash(string $data): string
    {
        return hash('sha256', "\x00" . $data, true);
    }

    public static function nodeHash(string $left, string $right): string
    {
        return hash('sha256', "\x01" . $left . $right, true);
    }

    /** @param list<string> $leaves leaf hashes */
    public static function root(array $leaves): string
    {
        $n = count($leaves);
        if ($n === 0) {
            return hash('sha256', '', true);
        }
        if ($n === 1) {
            return $leaves[0];
        }
        $k = self::split($n);

        return self::nodeHash(self::root(array_slice($leaves, 0, $k)), self::root(array_slice($leaves, $k)));
    }

    /**
     * Audit path for leaf $index (RFC 9162 2.1.3.1).
     *
     * @param list<string> $leaves
     * @return list<string>
     */
    public static function inclusionProof(int $index, array $leaves): array
    {
        $n = count($leaves);
        if ($index < 0 || $index >= $n) {
            throw new \OutOfRangeException('Leaf index out of range.');
        }
        if ($n === 1) {
            return [];
        }
        $k = self::split($n);

        return $index < $k
            ? [...self::inclusionProof($index, array_slice($leaves, 0, $k)), self::root(array_slice($leaves, $k))]
            : [...self::inclusionProof($index - $k, array_slice($leaves, $k)), self::root(array_slice($leaves, 0, $k))];
    }

    /**
     * Proof that the first $first leaves are a prefix of $leaves (RFC 9162 2.1.4.1).
     *
     * @param list<string> $leaves
     * @return list<string>
     */
    public static function consistencyProof(int $first, array $leaves): array
    {
        if ($first < 1 || $first > count($leaves)) {
            throw new \OutOfRangeException('Invalid tree size for a consistency proof.');
        }

        return self::subproof($first, $leaves, true);
    }

    /**
     * @param list<string> $path
     */
    public static function verifyInclusion(string $leafHash, int $index, int $treeSize, array $path, string $root): bool
    {
        if ($index < 0 || $index >= $treeSize) {
            return false;
        }

        $fn = $index;
        $sn = $treeSize - 1;
        $r = $leafHash;

        foreach ($path as $p) {
            if ($sn === 0) {
                return false;
            }
            if (($fn & 1) === 1 || $fn === $sn) {
                $r = self::nodeHash($p, $r);
                while (($fn & 1) === 0 && $fn !== 0) {
                    $fn >>= 1;
                    $sn >>= 1;
                }
            } else {
                $r = self::nodeHash($r, $p);
            }
            $fn >>= 1;
            $sn >>= 1;
        }

        return $sn === 0 && hash_equals($root, $r);
    }

    /**
     * @param list<string> $proof
     */
    public static function verifyConsistency(int $first, int $second, string $firstRoot, string $secondRoot, array $proof): bool
    {
        if ($first < 1 || $first > $second) {
            return false;
        }
        if ($first === $second) {
            return $proof === [] && hash_equals($firstRoot, $secondRoot);
        }
        if (($first & ($first - 1)) === 0) {
            array_unshift($proof, $firstRoot);
        }
        if ($proof === []) {
            return false;
        }

        $fn = $first - 1;
        $sn = $second - 1;
        while (($fn & 1) === 1) {
            $fn >>= 1;
            $sn >>= 1;
        }

        $fr = $sr = $proof[0];
        foreach (array_slice($proof, 1) as $c) {
            if ($sn === 0) {
                return false;
            }
            if (($fn & 1) === 1 || $fn === $sn) {
                $fr = self::nodeHash($c, $fr);
                $sr = self::nodeHash($c, $sr);
                while (($fn & 1) === 0 && $fn !== 0) {
                    $fn >>= 1;
                    $sn >>= 1;
                }
            } else {
                $sr = self::nodeHash($sr, $c);
            }
            $fn >>= 1;
            $sn >>= 1;
        }

        return $sn === 0 && hash_equals($firstRoot, $fr) && hash_equals($secondRoot, $sr);
    }

    /**
     * Add a leaf hash to the compact range (the roots of the perfect subtrees, left to
     * right) of a tree of $size leaves. Same algorithm as compactAppend in
     * public/assets/transparency.js; it lets a reader rebuild a root leaf by leaf while
     * keeping only O(log n) hashes.
     *
     * @param list<string> $frontier
     * @return list<string>
     */
    public static function compactAppend(array $frontier, int $size, string $leafHash): array
    {
        $frontier[] = $leafHash;
        for ($s = $size; $s % 2 === 1; $s = intdiv($s, 2)) {
            $right = (string) array_pop($frontier);
            $left = (string) array_pop($frontier);
            $frontier[] = self::nodeHash($left, $right);
        }

        return $frontier;
    }

    /**
     * The root of the tree a compact range covers.
     *
     * @param list<string> $frontier
     */
    public static function compactRoot(array $frontier): string
    {
        if ($frontier === []) {
            return hash('sha256', '', true);
        }
        $root = $frontier[count($frontier) - 1];
        for ($i = count($frontier) - 2; $i >= 0; $i--) {
            $root = self::nodeHash($frontier[$i], $root);
        }

        return $root;
    }

    /**
     * @param list<string> $leaves
     * @return list<string>
     */
    private static function subproof(int $m, array $leaves, bool $complete): array
    {
        $n = count($leaves);
        if ($m === $n) {
            return $complete ? [] : [self::root($leaves)];
        }
        $k = self::split($n);

        return $m <= $k
            ? [...self::subproof($m, array_slice($leaves, 0, $k), $complete), self::root(array_slice($leaves, $k))]
            : [...self::subproof($m - $k, array_slice($leaves, $k), false), self::root(array_slice($leaves, 0, $k))];
    }

    /** Largest power of two strictly smaller than $n. */
    private static function split(int $n): int
    {
        $k = 1;
        while ($k << 1 < $n) {
            $k <<= 1;
        }

        return $k;
    }
}
