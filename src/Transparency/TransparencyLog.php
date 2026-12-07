<?php

declare(strict_types=1);

namespace Deost\Ams\Transparency;

use Deost\Ams\Support\Database;
use PDO;

/**
 * Key transparency: every public-key binding (username ↔ X25519 + Ed25519 keys) is
 * appended to a public Merkle log, and the server signs each tree head.
 *
 * - Clients check that the keys they encrypt to are *in* the log (inclusion proofs).
 * - Clients remember the last tree head they saw and demand proof that the new one
 *   only *extends* it (consistency proofs), so history cannot be rewritten.
 * - Each client audits its own entries: a key it never registered is an alarm.
 *
 * Anyone can mirror the log through the public API and watch it.
 */
final class TransparencyLog
{
    /** @var list<string>|null */
    private ?array $leaves = null;

    /** @var non-empty-string */
    private readonly string $signingSeed;

    /**
     * @param list<string> $witnesses raw Ed25519 public keys of the witnesses this deployment trusts
     */
    public function __construct(
        private readonly PDO $pdo,
        #[\SensitiveParameter] string $signingSeed,
        private readonly array $witnesses = [],
    ) {
        if (strlen($signingSeed) !== SODIUM_CRYPTO_SIGN_SEEDBYTES) {
            throw new \InvalidArgumentException('The log signing seed must be 32 bytes.');
        }
        $this->signingSeed = $signingSeed;
    }

    /**
     * Store a witness cosignature. The server checks it too: the root must be the
     * real root at that size and the signature must verify, so the table can only
     * ever hold true statements about this log.
     *
     * @return bool false when the witness is not one this deployment trusts
     */
    public function cosign(string $witnessPublic, int $size, string $rootHex, string $signature): bool
    {
        if ($witnessPublic === '' || !in_array($witnessPublic, $this->witnesses, true)) {
            return false;
        }
        if ($size < 1 || $size > count($this->leaves())) {
            throw new \InvalidArgumentException('That tree size does not exist yet.');
        }
        if ($rootHex !== bin2hex(MerkleTree::root(array_slice($this->leaves(), 0, $size)))) {
            throw new \InvalidArgumentException('That is not the root at that size.');
        }
        if (strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES || !sodium_crypto_sign_verify_detached($signature, Witness::message($size, $rootHex), $witnessPublic)) {
            throw new \InvalidArgumentException('Bad witness signature.');
        }
        $this->pdo->prepare('INSERT IGNORE INTO transparency_cosignatures (witness_public, tree_size, root_hash, signature) VALUES (?, ?, ?, ?)')
            ->execute([$witnessPublic, $size, hex2bin($rootHex), $signature]);

        return true;
    }

    /**
     * The newest cosignature from each trusted witness, each with a consistency proof
     * from the witnessed size to the current head. A client that verifies both knows
     * the head it was given extends a tree an outside party has seen.
     *
     * @return list<array{public_key: string, tree_size: int, root_hash: string, signature: string, consistency: list<string>}>
     */
    public function witnessed(): array
    {
        if ($this->witnesses === []) {
            return [];
        }
        $size = count($this->leaves());
        $out = [];
        foreach ($this->witnesses as $key) {
            $stmt = $this->pdo->prepare('SELECT tree_size, root_hash, signature FROM transparency_cosignatures WHERE witness_public = ? AND tree_size <= ? ORDER BY tree_size DESC LIMIT 1');
            $stmt->execute([$key, $size]);
            $row = $stmt->fetch();
            if (!is_array($row)) {
                continue;
            }
            $seen = (int) $row['tree_size'];
            $out[] = [
                'public_key' => base64_encode($key),
                'tree_size' => $seen,
                'root_hash' => bin2hex((string) $row['root_hash']),
                'signature' => base64_encode((string) $row['signature']),
                'consistency' => $seen === $size ? [] : $this->consistency($seen),
            ];
        }

        return $out;
    }

    /** @return list<string> base64 public keys of the witnesses this deployment trusts */
    public function witnessKeys(): array
    {
        return array_map('base64_encode', $this->witnesses);
    }

    public function publicKey(): string
    {
        return sodium_crypto_sign_publickey($this->keyPair());
    }

    /** Sign a domain-labelled statement with the log key, for policies clients should trust like the log. */
    public function sign(string $message): string
    {
        return sodium_crypto_sign_detached($message, $this->secretKey());
    }

    /**
     * Append a key binding. Returns its leaf index.
     */
    public function append(int $userId, string $username, string $boxPublic, string $signPublic): int
    {
        return $this->appendPayload($userId, [
            'v' => 1,
            'type' => 'identity',
            'user_id' => $userId,
            'username' => $username,
            'box_public' => base64_encode($boxPublic),
            'sign_public' => base64_encode($signPublic),
            'logged_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ]);
    }

    /** @param array<string, mixed> $entry */
    private function appendPayload(int $userId, array $entry): int
    {
        $payload = json_encode($entry, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);

        // Serialise appends with a named lock so indices stay dense and gap-free.
        if ((int) Database::run($this->pdo, "SELECT GET_LOCK('ams_transparency_log', 10)")->fetchColumn() !== 1) {
            throw new \RuntimeException('Transparency log is busy; try again.');
        }
        try {
            $next = (int) Database::run($this->pdo, 'SELECT COALESCE(MAX(idx) + 1, 0) FROM transparency_log')->fetchColumn();
            $this->pdo->prepare('INSERT INTO transparency_log (idx, leaf_hash, payload, user_id) VALUES (?, ?, ?, ?)')
                ->execute([$next, MerkleTree::leafHash($payload), $payload, $userId]);
        } finally {
            $this->pdo->query("SELECT RELEASE_LOCK('ams_transparency_log')");
        }

        $this->leaves = null;

        return $next;
    }

    /**
     * Append a device binding: which MLS signature key belongs to which account.
     * The owner's client audits these too, so a device the owner never added is
     * as loud an alarm as a swapped identity key.
     */
    public function appendDevice(int $userId, string $username, string $deviceId, string $mlsSignaturePublic): int
    {
        return $this->appendPayload($userId, [
            'v' => 1,
            'type' => 'device',
            'user_id' => $userId,
            'username' => $username,
            'device_id' => $deviceId,
            'mls_signature_public' => base64_encode($mlsSignaturePublic),
            'logged_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ]);
    }

    /** A device binding withdrawn. Auditors drop the device from the owner's set from here on. */
    public function appendDeviceRevocation(int $userId, string $username, string $deviceId): int
    {
        return $this->appendPayload($userId, [
            'v' => 1,
            'type' => 'device-revoked',
            'user_id' => $userId,
            'username' => $username,
            'device_id' => $deviceId,
            'logged_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ]);
    }

    /**
     * The signed tree head for the current log.
     *
     * @return array{tree_size: int, root_hash: string, timestamp: int, signature: string, log_public_key: string}
     */
    public function head(): array
    {
        $leaves = $this->leaves();
        $size = count($leaves);
        $root = bin2hex(MerkleTree::root($leaves));
        $timestamp = (int) floor(microtime(true) * 1000);

        return [
            'tree_size' => $size,
            'root_hash' => $root,
            'timestamp' => $timestamp,
            'signature' => base64_encode(sodium_crypto_sign_detached(self::headMessage($size, $root, $timestamp), $this->secretKey())),
            'log_public_key' => base64_encode($this->publicKey()),
        ];
    }

    public static function headMessage(int $size, string $rootHex, int $timestamp): string
    {
        return "ams:sth:v1:{$size}:{$rootHex}:{$timestamp}";
    }

    /**
     * Every entry for a user, each with an inclusion proof against the current head.
     *
     * @return list<array{index: int, payload: string, proof: list<string>}>
     */
    public function entriesFor(int $userId): array
    {
        $stmt = $this->pdo->prepare('SELECT idx, payload FROM transparency_log WHERE user_id = ? ORDER BY idx');
        $stmt->execute([$userId]);
        $leaves = $this->leaves();

        return array_values(array_map(static fn (array $row) => [
            'index' => (int) $row['idx'],
            'payload' => (string) $row['payload'],
            'proof' => array_map('bin2hex', MerkleTree::inclusionProof((int) $row['idx'], $leaves)),
        ], $stmt->fetchAll()));
    }

    /** @return list<string> hex-encoded proof that the tree of size $from is a prefix of the current tree */
    public function consistency(int $from): array
    {
        return array_map('bin2hex', MerkleTree::consistencyProof($from, $this->leaves()));
    }

    /**
     * A page of raw log entries (for the public log viewer and external monitors).
     *
     * @return list<array{index: int, payload: string, leaf_hash: string, created_at: string}>
     */
    public function entries(int $offset, int $limit): array
    {
        $stmt = $this->pdo->prepare('SELECT idx, payload, leaf_hash, created_at FROM transparency_log ORDER BY idx LIMIT ? OFFSET ?');
        $stmt->bindValue(1, $limit, PDO::PARAM_INT);
        $stmt->bindValue(2, $offset, PDO::PARAM_INT);
        $stmt->execute();

        return array_values(array_map(static fn (array $r) => [
            'index' => (int) $r['idx'],
            'payload' => (string) $r['payload'],
            'leaf_hash' => bin2hex($r['leaf_hash']),
            'created_at' => (string) $r['created_at'],
        ], $stmt->fetchAll()));
    }

    /** Number of leaves, without hashing the tree. */
    public function size(): int
    {
        return (int) Database::run($this->pdo, 'SELECT COUNT(*) FROM transparency_log')->fetchColumn();
    }

    /**
     * Leaves [$start, $end) as stored, in index order: what a client needs to rebuild the
     * tree and check that nothing about it was left out (internal review #3). The caller
     * bounds the range; a range past the end returns what exists.
     *
     * @return list<array{index: int, payload: string}>
     */
    public function leafRange(int $start, int $end): array
    {
        $stmt = $this->pdo->prepare('SELECT idx, payload FROM transparency_log WHERE idx >= ? AND idx < ? ORDER BY idx');
        $stmt->bindValue(1, $start, PDO::PARAM_INT);
        $stmt->bindValue(2, $end, PDO::PARAM_INT);
        $stmt->execute();

        return array_values(array_map(static fn (array $r) => [
            'index' => (int) $r['idx'],
            'payload' => (string) $r['payload'],
        ], $stmt->fetchAll()));
    }

    /**
     * Proof that the tree of $first leaves is a prefix of the tree of $second leaves.
     *
     * @return list<string> hex
     */
    public function consistencyBetween(int $first, int $second): array
    {
        $leaves = $this->leaves();
        if ($second < $first || $second > count($leaves)) {
            throw new \OutOfRangeException('Invalid tree size for a consistency proof.');
        }
        if ($first === $second) {
            return [];
        }

        return array_map('bin2hex', MerkleTree::consistencyProof($first, array_slice($leaves, 0, $second)));
    }

    /** @return list<string> */
    private function leaves(): array
    {
        return $this->leaves ??= array_values(array_map(
            static fn ($h) => (string) $h,
            Database::run($this->pdo, 'SELECT leaf_hash FROM transparency_log ORDER BY idx')->fetchAll(PDO::FETCH_COLUMN),
        ));
    }

    /** @return non-empty-string */
    private function keyPair(): string
    {
        return sodium_crypto_sign_seed_keypair($this->signingSeed);
    }

    /** @return non-empty-string */
    private function secretKey(): string
    {
        return sodium_crypto_sign_secretkey($this->keyPair());
    }
}
