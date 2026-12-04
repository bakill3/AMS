<?php

declare(strict_types=1);

// Oracle for tests/js/differential.test.mjs: reads a JSON list of cases on stdin, runs
// each through the PHP implementation and prints the results as JSON. It loads the two
// classes directly so the test needs only PHP with sodium, not a Composer install.

require __DIR__ . '/../../src/Crypto/CryptoException.php';
require __DIR__ . '/../../src/Crypto/Protocol.php';
require __DIR__ . '/../../src/Transparency/MerkleTree.php';

use Deost\Ams\Crypto\Protocol;
use Deost\Ams\Transparency\MerkleTree;

$hex = static fn (array $list): array => array_map('bin2hex', $list);
$out = [];
foreach (json_decode((string) file_get_contents('php://stdin'), true, 512, JSON_THROW_ON_ERROR) as $c) {
    $out[] = match ($c['op']) {
        'merkle' => (static function () use ($c, $hex): array {
            $leaves = array_map([MerkleTree::class, 'leafHash'], $c['leaves']);

            return [
                'root' => bin2hex(MerkleTree::root($leaves)),
                'firstRoot' => bin2hex(MerkleTree::root(array_slice($leaves, 0, $c['first']))),
                'inclusion' => $hex(MerkleTree::inclusionProof($c['index'], $leaves)),
                'consistency' => $c['first'] === count($leaves) ? [] : $hex(MerkleTree::consistencyProof($c['first'], $leaves)),
            ];
        })(),
        'verify-merkle' => [
            'inclusion' => MerkleTree::verifyInclusion(MerkleTree::leafHash($c['leaf']), $c['index'], $c['size'], array_map('hex2bin', $c['path']), (string) hex2bin($c['root'])),
            'consistency' => MerkleTree::verifyConsistency($c['first'], $c['size'], (string) hex2bin($c['firstRoot']), (string) hex2bin($c['root']), array_map('hex2bin', $c['proof'])),
        ],
        'pad' => ['padded' => base64_encode(Protocol::pad(base64_decode($c['data'])))],
        'seal' => array_map('base64_encode', Protocol::encryptMessage($c['payload'], base64_decode($c['key']), $c['cid'], $c['epoch'], $c['sender'], $c['counter'], base64_decode($c['signSecret']))),
        'open' => (static function () use ($c): array {
            $args = [$c['cid'], $c['epoch'], $c['sender'], $c['counter']];
            $nonce = base64_decode($c['nonce']);
            $ct = base64_decode($c['ciphertext']);
            try {
                $payload = Protocol::decryptMessage($nonce, $ct, base64_decode($c['key']), ...$args);
            } catch (Throwable $e) {
                $payload = null;
            }

            return ['payload' => $payload, 'signed' => Protocol::verifySignature(...[...$args, $nonce, $ct, base64_decode($c['signature']), base64_decode($c['signPublic'])])];
        })(),
    };
}
echo json_encode($out, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
