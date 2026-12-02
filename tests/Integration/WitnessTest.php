<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\Transparency\MerkleTree;
use Deost\Ams\Transparency\TransparencyLog;
use Deost\Ams\Transparency\Witness;
use Deost\Ams\Transparency\WitnessAlarm;

final class WitnessTest extends IntegrationTestCase
{
    /** A witness that talks to the log directly, the way the CLI talks to it over HTTP. */
    private function observe(Witness $witness, TransparencyLog $log): array
    {
        return $witness->observe($log->head(), static fn (int $offset): array => array_map(
            static fn (array $e): array => ['index' => $e['index'], 'payload' => $e['payload'], 'leaf_hash' => $e['leaf_hash']],
            $log->entries($offset, 100),
        ));
    }

    public function testWitnessCosignsAndClientsGetAProofFromTheWitnessedSize(): void
    {
        $app = $this->appWithDatabase();
        $this->makeUser('wt_seed');

        $witness = Witness::fresh();
        $log = new TransparencyLog($app->pdo(), $app->vault()->derive('transparency-log-signing-key'), [$witness->publicKey()]);

        $cosig = $this->observe($witness, $log);
        self::assertSame($log->head()['tree_size'], $cosig['tree_size']);
        self::assertTrue($log->cosign($witness->publicKey(), $cosig['tree_size'], $cosig['root_hash'], base64_decode($cosig['signature'])));

        // State round-trips, and the restored witness carries the same key and prefix.
        $restored = Witness::fromState($witness->toState());
        self::assertSame($witness->publicKey(), $restored->publicKey());
        self::assertSame($witness->size(), $restored->size());

        // The log grows; the client gets the old cosignature plus a proof up to now.
        $this->makeUser('wt_more');
        $this->makeUser('wt_more');
        $head = $log->head();
        $witnessed = $log->witnessed();
        self::assertCount(1, $witnessed);
        self::assertSame($cosig['tree_size'], $witnessed[0]['tree_size']);
        self::assertTrue(sodium_crypto_sign_verify_detached(
            base64_decode($witnessed[0]['signature']),
            Witness::message($witnessed[0]['tree_size'], $witnessed[0]['root_hash']),
            base64_decode($witnessed[0]['public_key']),
        ));
        self::assertTrue(MerkleTree::verifyConsistency(
            $witnessed[0]['tree_size'],
            $head['tree_size'],
            (string) hex2bin($witnessed[0]['root_hash']),
            (string) hex2bin($head['root_hash']),
            array_map(static fn (string $h): string => (string) hex2bin($h), $witnessed[0]['consistency']),
        ), 'The current head extends the witnessed tree.');

        // The restored witness catches up and cosigns the new head.
        $again = $this->observe($restored, $log);
        self::assertSame($head['tree_size'], $again['tree_size']);
        self::assertSame($head['root_hash'], $again['root_hash']);
    }

    public function testServerRefusesCosignaturesThatAreNotTrueOrNotFromAListedWitness(): void
    {
        $app = $this->appWithDatabase();
        $this->makeUser('wt_ref');
        $witness = Witness::fresh();
        $stranger = Witness::fresh();
        $log = new TransparencyLog($app->pdo(), $app->vault()->derive('transparency-log-signing-key'), [$witness->publicKey()]);
        $cosig = $this->observe($witness, $log);
        $strangerCosig = $this->observe($stranger, $log);

        self::assertFalse($log->cosign($stranger->publicKey(), $strangerCosig['tree_size'], $strangerCosig['root_hash'], base64_decode($strangerCosig['signature'])));

        $this->expectException(\InvalidArgumentException::class);
        $log->cosign($witness->publicKey(), $cosig['tree_size'], str_repeat('00', 32), base64_decode($cosig['signature']));
    }

    public function testWitnessesCrossCheckEachOtherThroughTheLog(): void
    {
        $app = $this->appWithDatabase();
        $this->makeUser('wt_gossip');
        $a = Witness::fresh();
        $b = Witness::fresh();
        $log = new TransparencyLog($app->pdo(), $app->vault()->derive('transparency-log-signing-key'), [$a->publicKey(), $b->publicKey()]);

        $cosigA = $this->observe($a, $log);
        $log->cosign($a->publicKey(), $cosigA['tree_size'], $cosigA['root_hash'], base64_decode($cosigA['signature']));
        // Grow the log through the same instance; it caches its leaves.
        $log->append(1, 'wt_gossip_more', random_bytes(32), random_bytes(32));
        $this->observe($b, $log);

        // B is ahead of A; A's claim covers a prefix B can recompute, so B confirms it.
        self::assertSame(1, $b->crossCheck($log->witnessed()));
        // A has not caught up to B's size yet, so A has nothing to compare and raises nothing.
        $cosigB = $this->observe($b, $log);
        $log->cosign($b->publicKey(), $cosigB['tree_size'], $cosigB['root_hash'], base64_decode($cosigB['signature']));
        self::assertSame(0, $a->crossCheck($log->witnessed()));
        $this->observe($a, $log);
        self::assertSame(1, $a->crossCheck($log->witnessed()));

        // A peer that signed a different root at a size we hold is a split view. The
        // server cannot forge this (it lacks B's key), only B's own honest signature counts.
        $lie = bin2hex(MerkleTree::root([MerkleTree::leafHash('another history')]));
        $signedLie = base64_encode(sodium_crypto_sign_detached(Witness::message(1, $lie), sodium_crypto_sign_secretkey(sodium_crypto_sign_seed_keypair(base64_decode(json_decode($b->toState(), true)['seed'])))));
        $unsignedLie = ['public_key' => base64_encode($b->publicKey()), 'tree_size' => 1, 'root_hash' => $lie, 'signature' => base64_encode(random_bytes(64))];
        self::assertSame(0, $a->crossCheck([$unsignedLie]), 'a claim without a valid signature is ignored');

        $this->expectException(WitnessAlarm::class);
        $a->crossCheck([['public_key' => base64_encode($b->publicKey()), 'tree_size' => 1, 'root_hash' => $lie, 'signature' => $signedLie]]);
    }

    public function testWitnessRaisesTheAlarmOnASplitView(): void
    {
        $app = $this->appWithDatabase();
        $this->makeUser('wt_split');
        $log = $app->transparency();
        $witness = Witness::fresh();
        $this->observe($witness, $log);

        // A server that shows this witness a different history: same size, different leaves.
        $forged = new TransparencyLog($app->pdo(), $app->vault()->derive('transparency-log-signing-key'));
        $head = $forged->head();
        $head['root_hash'] = bin2hex(MerkleTree::root([MerkleTree::leafHash('not what you saw')]));
        $head['signature'] = base64_encode(sodium_crypto_sign_detached(
            TransparencyLog::headMessage($head['tree_size'], $head['root_hash'], $head['timestamp']),
            sodium_crypto_sign_secretkey(sodium_crypto_sign_seed_keypair($app->vault()->derive('transparency-log-signing-key'))),
        ));

        $this->expectException(WitnessAlarm::class);
        $witness->observe($head, static fn (int $offset): array => []);
    }

    public function testWitnessRaisesTheAlarmWhenTheLogShrinks(): void
    {
        $app = $this->appWithDatabase();
        $this->makeUser('wt_shrink');
        $log = $app->transparency();
        $witness = Witness::fresh();
        $this->observe($witness, $log);

        $head = $log->head();
        $head['tree_size'] = $head['tree_size'] - 1;
        $head['root_hash'] = bin2hex(MerkleTree::root(array_slice(
            array_map(static fn (array $e): string => (string) hex2bin($e['leaf_hash']), $log->entries(0, 1000)),
            0,
            $head['tree_size'],
        )));
        $head['signature'] = base64_encode(sodium_crypto_sign_detached(
            TransparencyLog::headMessage($head['tree_size'], $head['root_hash'], $head['timestamp']),
            sodium_crypto_sign_secretkey(sodium_crypto_sign_seed_keypair($app->vault()->derive('transparency-log-signing-key'))),
        ));

        $this->expectException(WitnessAlarm::class);
        $witness->observe($head, static fn (int $offset): array => []);
    }
}
