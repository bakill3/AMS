<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\Transparency\MerkleTree;
use Deost\Ams\Transparency\TransparencyLog;

final class TransparencyLogTest extends IntegrationTestCase
{
    public function testRegistrationsAreLoggedProvablyAndHeadsAreSigned(): void
    {
        $app = $this->appWithDatabase();
        $log = $app->transparency();

        $before = $log->head();
        $alice = $this->makeUser('tl_alice');
        $log2 = new TransparencyLog($app->pdo(), $app->vault()->derive('transparency-log-signing-key'));
        $head = $log2->head();

        self::assertSame($before['tree_size'] + 1, $head['tree_size']);
        self::assertTrue(sodium_crypto_sign_verify_detached(
            base64_decode($head['signature']),
            TransparencyLog::headMessage($head['tree_size'], $head['root_hash'], $head['timestamp']),
            base64_decode($head['log_public_key']),
        ), 'The tree head is signed by the log key.');

        $entries = $log2->entriesFor($alice['id']);
        self::assertCount(1, $entries);
        $payload = json_decode($entries[0]['payload'], true);
        self::assertSame(base64_encode($alice['box_public']), $payload['box_public']);
        self::assertSame(base64_encode($alice['sign_public']), $payload['sign_public']);
        self::assertTrue(MerkleTree::verifyInclusion(
            MerkleTree::leafHash($entries[0]['payload']),
            $entries[0]['index'],
            $head['tree_size'],
            array_map('hex2bin', $entries[0]['proof']),
            hex2bin($head['root_hash']),
        ));

        if ($before['tree_size'] > 0) {
            self::assertTrue(MerkleTree::verifyConsistency(
                $before['tree_size'],
                $head['tree_size'],
                hex2bin($before['root_hash']),
                hex2bin($head['root_hash']),
                array_map('hex2bin', $log2->consistency($before['tree_size'])),
            ), 'The new head extends the old one.');
        }
    }
}
