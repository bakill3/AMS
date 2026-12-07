<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\Controllers\ApiController;
use Deost\Ams\Http\Request;
use Deost\Ams\Mls\DeliveryService;
use Deost\Ams\Transparency\MerkleTree;

/**
 * GET /api/transparency/leaves: the leaf range a browser reads to rebuild the log and
 * find every entry naming its account (internal review #3).
 */
final class TransparencyLeavesTest extends IntegrationTestCase
{
    protected function tearDown(): void
    {
        $_SESSION = [];
        parent::tearDown();
    }

    /** @param array<string, string> $query */
    private function call(string $action, int $userId, array $query): mixed
    {
        $_SESSION = ['uid' => $userId];
        $response = (new ApiController($this->appWithDatabase()))->{$action}(new Request('GET', '/api/transparency/' . $action, $query));

        return json_decode($response->body, true, flags: JSON_THROW_ON_ERROR);
    }

    /** @param array{id: int, sign_secret: string} $user */
    private function addDevice(array $user): string
    {
        $deviceId = bin2hex(random_bytes(16));
        $mlsPublic = base64_encode(sodium_crypto_sign_publickey(sodium_crypto_sign_keypair()));
        $sig = sodium_crypto_sign_detached(DeliveryService::bindingMessage($user['id'], $deviceId, $mlsPublic), $user['sign_secret']);
        $this->appWithDatabase()->mls()->registerDevice($user['id'], $deviceId, 'laptop', $mlsPublic, base64_encode($sig));

        return $deviceId;
    }

    public function testLeavesRebuildTheSignedRootAndShowEveryEntryAboutTheUser(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('tlv_alice');
        $kept = $this->addDevice($alice);
        $gone = $this->addDevice($alice);
        $app->mls()->revokeDevice($alice['id'], $gone);
        $this->makeUser('tlv_bob');

        $head = $app->transparency()->head();
        $size = $head['tree_size'];
        $hashes = [];
        $mine = [];
        for ($start = 0; $start < $size; $start += ApiController::LEAF_PAGE) {
            $end = min($size, $start + ApiController::LEAF_PAGE);
            $page = $this->call('transparencyLeaves', $alice['id'], ['start' => (string) $start, 'end' => (string) $end]);
            self::assertNull($page['consistency']);
            self::assertSame(range($start, $end - 1), array_column($page['entries'], 'index'), 'every leaf, in order');
            foreach ($page['entries'] as $e) {
                $hashes[] = MerkleTree::leafHash($e['payload']);
                $p = json_decode($e['payload'], true);
                if ($p['user_id'] === $alice['id']) {
                    $mine[] = $p['type'] . ':' . ($p['device_id'] ?? '');
                }
            }
        }
        self::assertSame($head['root_hash'], bin2hex(MerkleTree::root($hashes)), 'the leaves rebuild the signed head');
        self::assertSame(['identity:', "device:{$kept}", "device:{$gone}", "device-revoked:{$gone}"], $mine);

        $audit = $this->call('transparencyAudit', $alice['id'], ['users' => (string) $alice['id']]);
        self::assertSame([$kept], $audit['own_devices'], 'the audit names the devices the server considers active');
    }

    public function testAShortScanGetsAConsistencyProofToTheHead(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('tlv_carol');
        $this->makeUser('tlv_dave');
        $head = $app->transparency()->head();
        $size = $head['tree_size'];
        $end = $size - 1;

        $page = $this->call('transparencyLeaves', $alice['id'], ['start' => (string) max(0, $end - 3), 'end' => (string) $end, 'tree_size' => (string) $size]);
        $all = array_map(static fn ($e) => MerkleTree::leafHash($e['payload']), $app->transparency()->leafRange(0, $end));
        self::assertTrue(MerkleTree::verifyConsistency(
            $end,
            $size,
            MerkleTree::root($all),
            hex2bin($head['root_hash']),
            array_map('hex2bin', $page['consistency']),
        ), 'the proof links the prefix the client rebuilt to the signed head');
    }

    public function testBadRangesAreRefused(): void
    {
        $alice = $this->makeUser('tlv_erin');
        $size = $this->appWithDatabase()->transparency()->head()['tree_size'];
        $id = $alice['id'];

        $this->assertHttpError(422, fn () => $this->call('transparencyLeaves', $id, []), 'no range');
        $this->assertHttpError(422, fn () => $this->call('transparencyLeaves', $id, ['start' => '2', 'end' => '2']), 'empty range');
        $this->assertHttpError(422, fn () => $this->call('transparencyLeaves', $id, ['start' => '-1', 'end' => '2']), 'negative start');
        $this->assertHttpError(422, fn () => $this->call('transparencyLeaves', $id, ['start' => '0', 'end' => (string) ($size + 1)]), 'past the head');
        $this->assertHttpError(422, fn () => $this->call('transparencyLeaves', $id, ['start' => '0', 'end' => (string) (ApiController::LEAF_PAGE + 1)]), 'page too large');
        $this->assertHttpError(422, fn () => $this->call('transparencyLeaves', $id, ['start' => '0', 'end' => '1', 'tree_size' => (string) ($size + 1)]), 'tree_size past the head');
        $this->assertHttpError(422, fn () => $this->call('transparencyLeaves', $id, ['start' => '0', 'end' => '1', 'tree_size' => 'x']), 'tree_size not a number');
        $_SESSION = [];
        $this->assertHttpError(401, fn () => (new ApiController($this->appWithDatabase()))->transparencyLeaves(new Request('GET', '/api/transparency/leaves', ['start' => '0', 'end' => '1'])), 'signed in only');
    }

    public function testTheEndpointIsRateLimited(): void
    {
        $alice = $this->makeUser('tlv_frank');
        for ($i = 0; $i < 120; $i++) {
            $this->call('transparencyLeaves', $alice['id'], ['start' => '0', 'end' => '1']);
        }
        $this->assertHttpError(429, fn () => $this->call('transparencyLeaves', $alice['id'], ['start' => '0', 'end' => '1']));
    }
}
