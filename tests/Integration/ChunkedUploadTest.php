<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\Chat\ChatService;
use Deost\Ams\Mls\DeliveryService;

/**
 * Large files: sealed chunks uploaded one by one, so a transfer resumes where it
 * stopped. The chunks here are random bytes of the right sizes; the server never
 * looks inside them.
 */
final class ChunkedUploadTest extends IntegrationTestCase
{
    /** @return array{id: int, device_id: string, row: int} */
    private function addDevice(array $user): array
    {
        $deviceId = bin2hex(random_bytes(16));
        $mlsPublic = base64_encode(sodium_crypto_sign_publickey(sodium_crypto_sign_keypair()));
        $sig = sodium_crypto_sign_detached(DeliveryService::bindingMessage($user['id'], $deviceId, $mlsPublic), $user['sign_secret']);
        $device = $this->appWithDatabase()->mls()->registerDevice($user['id'], $deviceId, 'laptop', $mlsPublic, base64_encode($sig));

        return ['id' => $user['id'], 'device_id' => $deviceId, 'row' => $device['id']];
    }

    public function testChunksUploadResumeAndDownloadOnlyWhenComplete(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $mallory = $this->makeUser('mallory');
        $aDev = $this->addDevice($alice);
        $bDev = $this->addDevice($bob);
        $this->addDevice($mallory);
        $cid = $app->mls()->create($alice['id'], $aDev['device_id'], 'direct', [$bob['username']], null, bin2hex(random_bytes(16)), base64_encode(random_bytes(80)), [(string) $bDev['row'] => base64_encode(random_bytes(200))])['conversation']['id'];
        $chat = $app->chat();
        $id = bin2hex(random_bytes(16));
        $full = random_bytes(ChatService::CHUNK_SEALED);
        $tail = random_bytes(500);

        $this->assertHttpError(422, fn () => $chat->startUpload($alice['id'], $cid, $id, 0));
        $this->assertHttpError(422, fn () => $chat->startUpload($alice['id'], $cid, $id, ChatService::MAX_CHUNKS + 1));
        $this->assertHttpError(404, fn () => $chat->startUpload($mallory['id'], $cid, $id, 3));
        self::assertSame(['id' => $id, 'chunks' => 3, 'received' => [], 'complete' => false], $chat->startUpload($alice['id'], $cid, $id, 3));

        // Sizes are checked without looking inside: every chunk but the last is full.
        $this->assertHttpError(422, fn () => $chat->uploadChunk($alice['id'], $id, 0, $tail));
        $this->assertHttpError(422, fn () => $chat->uploadChunk($alice['id'], $id, 3, $full));
        $this->assertHttpError(422, fn () => $chat->uploadChunk($alice['id'], $id, 2, $full . 'x'));
        $this->assertHttpError(404, fn () => $chat->uploadChunk($bob['id'], $id, 0, $full));
        $chat->uploadChunk($alice['id'], $id, 0, $full);
        $chat->uploadChunk($alice['id'], $id, 2, $tail);

        // Nothing is readable, and it cannot be completed, until every chunk is there.
        $this->assertHttpError(409, fn () => $chat->completeUpload($alice['id'], $id));
        $this->assertHttpError(404, fn () => $chat->chunkPath($bob['id'], $id, 0));

        // Resuming (same id, same shape) reports what is still missing.
        self::assertSame([0, 2], $chat->startUpload($alice['id'], $cid, $id, 3)['received']);
        $this->assertHttpError(409, fn () => $chat->startUpload($alice['id'], $cid, $id, 4));
        $chat->uploadChunk($alice['id'], $id, 1, $full);
        $chat->uploadChunk($alice['id'], $id, 1, $full); // a retried request replaces the chunk
        $chat->completeUpload($alice['id'], $id);
        $this->assertHttpError(409, fn () => $chat->uploadChunk($alice['id'], $id, 1, $full));

        self::assertSame($full, file_get_contents($chat->chunkPath($bob['id'], $id, 0)));
        self::assertSame($tail, file_get_contents($chat->chunkPath($bob['id'], $id, 2)));
        $this->assertHttpError(404, fn () => $chat->chunkPath($bob['id'], $id, 3));
        $this->assertHttpError(404, fn () => $chat->chunkPath($mallory['id'], $id, 0));
        $this->assertHttpError(404, fn () => $chat->attachmentPath($bob['id'], $id));
        self::assertSame(2 * ChatService::CHUNK_SEALED + 500, $app->attachments()->find($id)['bytes'] ?? null);
    }

    public function testPendingUploadsAreCappedAndAbandonedOnesPruned(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $aDev = $this->addDevice($alice);
        $bDev = $this->addDevice($bob);
        $cid = $app->mls()->create($alice['id'], $aDev['device_id'], 'direct', [$bob['username']], null, bin2hex(random_bytes(16)), base64_encode(random_bytes(80)), [(string) $bDev['row'] => base64_encode(random_bytes(200))])['conversation']['id'];
        $chat = $app->chat();
        $ids = [];
        for ($i = 0; $i < ChatService::MAX_PENDING_UPLOADS; $i++) {
            $ids[] = $id = bin2hex(random_bytes(16));
            $chat->startUpload($alice['id'], $cid, $id, 2);
        }
        $chat->uploadChunk($alice['id'], $ids[0], 0, random_bytes(ChatService::CHUNK_SEALED));
        $this->assertHttpError(429, fn () => $chat->startUpload($alice['id'], $cid, bin2hex(random_bytes(16)), 2));

        // An upload left unfinished past the limit is deleted with its chunk files.
        $path = $app->attachments()->chunkPath($ids[0], 0);
        self::assertFileExists($path);
        $app->pdo()->prepare('UPDATE attachments SET created_at = NOW(3) - INTERVAL 2 DAY WHERE id = ?')->execute([$ids[0]]);
        $chat->startUpload($alice['id'], $cid, bin2hex(random_bytes(16)), 2);
        self::assertFileDoesNotExist($path);
        self::assertNull($app->attachments()->find($ids[0]));
    }
}
