<?php

declare(strict_types=1);

namespace Deost\Ams\Transparency;

/**
 * An independent observer of the transparency log.
 *
 * A witness keeps its own copy of every leaf hash. Each round it downloads what
 * the log has added since last time, recomputes the root from its own copy and
 * compares it with the signed head. If they match, the log the witness sees is
 * the one the server is signing, and the witness cosigns the head. If they do
 * not, the server showed this witness a different history than it is showing
 * now, which is exactly the split view transparency is meant to catch.
 *
 * Clients receive those cosignatures together with a consistency proof from the
 * witnessed size to the current head, so the server cannot show a client a tree
 * that no witness has ever seen a prefix of.
 *
 * This class has no I/O; bin/ams transparency:witness wraps it with HTTP and a
 * state file so it can run anywhere, far away from the server it watches.
 */
final class Witness
{
    private const SEED_BYTES = SODIUM_CRYPTO_SIGN_SEEDBYTES;

    /**
     * @param non-empty-string $seed       32-byte Ed25519 seed
     * @param list<string>     $leaves     every leaf hash seen so far, in order
     * @param string|null      $logKey     the log's signing key, pinned on first contact
     */
    public function __construct(
        #[\SensitiveParameter] private readonly string $seed,
        private array $leaves = [],
        private ?string $logKey = null,
    ) {
        if (strlen($seed) !== self::SEED_BYTES) {
            throw new \InvalidArgumentException('A witness seed is 32 bytes.');
        }
    }

    public static function fresh(): self
    {
        return new self(random_bytes(self::SEED_BYTES));
    }

    public static function fromState(string $json): self
    {
        $state = json_decode($json, true, 8, JSON_THROW_ON_ERROR);
        if (!is_array($state) || !is_string($state['seed'] ?? null)) {
            throw new \RuntimeException('Unreadable witness state.');
        }
        $seed = base64_decode($state['seed'], true);
        if ($seed === false || $seed === '') {
            throw new \RuntimeException('Unreadable witness seed.');
        }
        $leaves = array_map(static fn ($h) => (string) hex2bin((string) $h), is_array($state['leaves'] ?? null) ? $state['leaves'] : []);
        $logKey = is_string($state['log_key'] ?? null) ? base64_decode($state['log_key'], true) : null;

        return new self($seed, array_values($leaves), $logKey === false ? null : $logKey);
    }

    public function toState(): string
    {
        return json_encode([
            'seed' => base64_encode($this->seed),
            'log_key' => $this->logKey === null ? null : base64_encode($this->logKey),
            'size' => count($this->leaves),
            'root' => bin2hex(MerkleTree::root($this->leaves)),
            'leaves' => array_map('bin2hex', $this->leaves),
        ], JSON_THROW_ON_ERROR);
    }

    public function publicKey(): string
    {
        return sodium_crypto_sign_publickey(sodium_crypto_sign_seed_keypair($this->seed));
    }

    public function size(): int
    {
        return count($this->leaves);
    }

    public static function message(int $size, string $rootHex): string
    {
        return "ams:witness:v1:{$size}:{$rootHex}";
    }

    /**
     * Gossip, relayed by the log itself: the head endpoint carries every other witness's
     * latest cosignature. Each one is a signed claim "at size N the root was R". Our own
     * leaves give us the root at N, so a claim that disagrees means the server showed
     * that witness a different history than it showed us. The server cannot forge a
     * claim (it lacks the peer's key); it can only withhold one, which the client
     * quorum catches.
     *
     * @param list<array{public_key: string, tree_size: int, root_hash: string, signature: string}> $peers
     * @return int how many peers' claims our copy of the log confirms
     *
     * @throws WitnessAlarm when a peer with a valid signature saw a different root
     */
    public function crossCheck(array $peers): int
    {
        $agree = 0;
        foreach ($peers as $peer) {
            $key = base64_decode($peer['public_key'], true);
            $signature = base64_decode($peer['signature'], true);
            if ($key === false || $key === '' || $key === $this->publicKey() || $signature === false || $signature === '') {
                continue;
            }
            if (!sodium_crypto_sign_verify_detached($signature, self::message($peer['tree_size'], $peer['root_hash']), $key)) {
                continue; // not a real claim by that peer; nothing to compare
            }
            if ($peer['tree_size'] < 1 || $peer['tree_size'] > count($this->leaves)) {
                continue; // ahead of us; we will compare once we catch up
            }
            if (bin2hex(MerkleTree::root(array_slice($this->leaves, 0, $peer['tree_size']))) !== $peer['root_hash']) {
                throw new WitnessAlarm(sprintf(
                    'Split view: witness %s… saw root %s… at size %d, this witness saw a different tree there.',
                    substr($peer['public_key'], 0, 12),
                    substr($peer['root_hash'], 0, 12),
                    $peer['tree_size'],
                ));
            }
            $agree++;
        }

        return $agree;
    }

    /**
     * Check a signed head against our own copy of the log and cosign it.
     *
     * @param array{tree_size: int, root_hash: string, timestamp: int, signature: string, log_public_key: string} $head
     * @param callable(int): list<array{index: int, payload: string, leaf_hash: string}> $page fetch entries from an offset
     * @return array{witness_public: string, tree_size: int, root_hash: string, signature: string}
     *
     * @throws WitnessAlarm when the log contradicts what this witness has seen before
     */
    public function observe(array $head, callable $page): array
    {
        $logKey = base64_decode($head['log_public_key'], true);
        if ($logKey === false || strlen($logKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            throw new WitnessAlarm('The head carries a malformed log key.');
        }
        if ($this->logKey !== null && $this->logKey !== $logKey) {
            throw new WitnessAlarm('The log signing key changed.');
        }
        $signature = base64_decode($head['signature'], true);
        if ($signature === false || $signature === '' || !sodium_crypto_sign_verify_detached($signature, TransparencyLog::headMessage($head['tree_size'], $head['root_hash'], $head['timestamp']), $logKey)) {
            throw new WitnessAlarm('The head signature is invalid.');
        }
        if ($head['tree_size'] < count($this->leaves)) {
            throw new WitnessAlarm(sprintf('The log shrank from %d to %d entries.', count($this->leaves), $head['tree_size']));
        }

        // Fetch what we have not seen yet. Every entry is checked against its own hash,
        // so a server cannot hand us a leaf hash for a payload that says something else.
        $leaves = $this->leaves;
        while (count($leaves) < $head['tree_size']) {
            $batch = $page(count($leaves));
            if ($batch === []) {
                throw new WitnessAlarm(sprintf('The log claims %d entries but serves only %d.', $head['tree_size'], count($leaves)));
            }
            foreach ($batch as $entry) {
                if (count($leaves) >= $head['tree_size']) {
                    break;
                }
                if ($entry['index'] !== count($leaves)) {
                    throw new WitnessAlarm(sprintf('Expected entry %d, got %d.', count($leaves), $entry['index']));
                }
                $hash = MerkleTree::leafHash($entry['payload']);
                if (bin2hex($hash) !== $entry['leaf_hash']) {
                    throw new WitnessAlarm("Entry {$entry['index']} does not hash to its leaf.");
                }
                $leaves[] = $hash;
            }
        }

        $root = bin2hex(MerkleTree::root($leaves));
        if ($root !== $head['root_hash']) {
            // Our prefix is fixed, so a different root means the server's tree does not
            // extend the one it showed us before: a rewritten history or a split view.
            throw new WitnessAlarm(sprintf('Root mismatch at size %d: the log is not consistent with what this witness saw before.', $head['tree_size']));
        }

        $this->leaves = $leaves;
        $this->logKey = $logKey;

        return [
            'witness_public' => base64_encode($this->publicKey()),
            'tree_size' => $head['tree_size'],
            'root_hash' => $root,
            'signature' => base64_encode(sodium_crypto_sign_detached(self::message($head['tree_size'], $root), sodium_crypto_sign_secretkey(sodium_crypto_sign_seed_keypair($this->seed)))),
        ];
    }
}
