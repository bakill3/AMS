<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

/**
 * Account settings sealed in the browser: the server stores an opaque padded blob per
 * account and name, and a version so two devices cannot overwrite each other unseen.
 */
final class SealedBlobsTest extends IntegrationTestCase
{
    public function testWritesAreVersionedAndScopedToTheAccount(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $blobs = $app->sealedBlobs();
        $one = base64_encode(str_repeat("\x01", 256));
        $two = base64_encode(str_repeat("\x02", 512));

        self::assertSame(['name' => 'folders', 'version' => 0, 'blob' => null], $blobs->get($alice['id'], 'folders'));

        self::assertSame(1, $blobs->put($alice['id'], 'folders', 0, $one)['version']);
        // A second device that also thinks nothing is stored yet loses, and keeps the first write.
        $this->assertHttpError(409, fn () => $blobs->put($alice['id'], 'folders', 0, $two));
        self::assertSame($one, $blobs->get($alice['id'], 'folders')['blob']);

        self::assertSame(2, $blobs->put($alice['id'], 'folders', 1, $two)['version']);
        // Writing against a version that has moved on is refused.
        $this->assertHttpError(409, fn () => $blobs->put($alice['id'], 'folders', 1, $one));
        self::assertSame(['name' => 'folders', 'version' => 2, 'blob' => $two], $blobs->get($alice['id'], 'folders'));

        // Another account sees nothing of it.
        self::assertSame(0, $blobs->get($bob['id'], 'folders')['version']);
    }

    public function testOnlyKnownNamesAndPaddedBlobsAreStored(): void
    {
        $app = $this->appWithDatabase();
        $alice = $this->makeUser('alice');
        $blobs = $app->sealedBlobs();

        $this->assertHttpError(404, fn () => $blobs->get($alice['id'], 'anything'));
        $this->assertHttpError(404, fn () => $blobs->put($alice['id'], '../folders', 0, base64_encode(str_repeat('x', 256))));
        // Unpadded, empty, oversized or not base64.
        $this->assertHttpError(422, fn () => $blobs->put($alice['id'], 'folders', 0, base64_encode(str_repeat('x', 300))));
        $this->assertHttpError(422, fn () => $blobs->put($alice['id'], 'folders', 0, ''));
        $this->assertHttpError(422, fn () => $blobs->put($alice['id'], 'folders', 0, base64_encode(str_repeat('x', 16384 + 256))));
        $this->assertHttpError(422, fn () => $blobs->put($alice['id'], 'folders', 0, 'not base64!'));
        // A negative version (what the controller passes for a missing one) matches nothing.
        $this->assertHttpError(409, fn () => $blobs->put($alice['id'], 'folders', -1, base64_encode(str_repeat('x', 256))));
        self::assertSame(0, $blobs->get($alice['id'], 'folders')['version']);
    }
}
