<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\Mls\DeliveryService;

/**
 * Communities: the server keeps membership and roles and checks who may create
 * conversations in a community and change their membership. The conversations are
 * ordinary MLS groups, so the blobs here are opaque bytes as in MlsDeliveryTest.
 */
final class CommunityTest extends IntegrationTestCase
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

    private static function blob(int $len = 80): string
    {
        return base64_encode(random_bytes($len));
    }

    public function testRolesDecideWhoManagesTheCommunity(): void
    {
        $app = $this->appWithDatabase();
        $owner = $this->makeUser('owner');
        $bob = $this->makeUser('bob');
        $carol = $this->makeUser('carol');
        $outsider = $this->makeUser('outsider');

        $this->assertHttpError(422, fn () => $app->communities()->create($owner['id'], '   '));
        $community = $app->communities()->create($owner['id'], 'Book club');
        $id = $community['id'];
        self::assertSame([['id' => $owner['id'], 'role' => 'owner']], array_map(static fn ($m) => ['id' => $m['id'], 'role' => $m['role']], $community['members']));
        // Members carry the keys a browser checks against the transparency log, as in every other user listing.
        self::assertSame(base64_encode($owner['box_public']), $community['members'][0]['box_public']);
        self::assertSame(base64_encode($owner['sign_public']), $community['members'][0]['sign_public']);
        json_encode($community, JSON_THROW_ON_ERROR);

        // Outsiders cannot even see it.
        $this->assertHttpError(404, fn () => $app->communities()->get($outsider['id'], $id));
        $this->assertHttpError(404, fn () => $app->communities()->addMembers($outsider['id'], $id, [$bob['username']]));

        $app->communities()->addMembers($owner['id'], $id, [$bob['username'], $carol['username']]);
        self::assertSame([$id], array_column($app->communities()->listFor($bob['id']), 'id'));
        $this->assertHttpError(404, fn () => $app->communities()->addMembers($owner['id'], $id, ['nobody_by_that_name']));

        // Members cannot add people or change roles; only the owner changes roles.
        $this->assertHttpError(403, fn () => $app->communities()->addMembers($bob['id'], $id, [$outsider['username']]));
        $this->assertHttpError(403, fn () => $app->communities()->setRole($bob['id'], $id, $carol['username'], 'admin'));
        $app->communities()->setRole($owner['id'], $id, $bob['username'], 'admin');
        $this->assertHttpError(403, fn () => $app->communities()->setRole($bob['id'], $id, $carol['username'], 'admin'));
        $this->assertHttpError(422, fn () => $app->communities()->setRole($owner['id'], $id, $carol['username'], 'owner'));
        $this->assertHttpError(422, fn () => $app->communities()->setRole($owner['id'], $id, $owner['username'], 'member'));

        // Admins add people; they cannot remove other admins, and nobody removes the owner.
        $app->communities()->addMembers($bob['id'], $id, [$outsider['username']]);
        $app->communities()->setRole($owner['id'], $id, $carol['username'], 'admin');
        $this->assertHttpError(403, fn () => $app->communities()->removeMember($bob['id'], $id, $carol['username']));
        $this->assertHttpError(422, fn () => $app->communities()->removeMember($bob['id'], $id, $owner['username']));
        $this->assertHttpError(422, fn () => $app->communities()->removeMember($owner['id'], $id, $owner['username']));
        $this->assertHttpError(403, fn () => $app->communities()->removeMember($outsider['id'], $id, $bob['username']));

        // Anyone may leave.
        $app->communities()->removeMember($outsider['id'], $id, $outsider['username']);
        self::assertSame([], $app->communities()->listFor($outsider['id']));
    }

    public function testChannelsAndGroupsFollowCommunityRules(): void
    {
        $app = $this->appWithDatabase();
        $owner = $this->makeUser('owner');
        $bob = $this->makeUser('bob');
        $carol = $this->makeUser('carol');
        $outsider = $this->makeUser('outsider');
        $oDev = $this->addDevice($owner);
        $bDev = $this->addDevice($bob);
        $cDev = $this->addDevice($carol);
        $xDev = $this->addDevice($outsider);
        $id = $app->communities()->create($owner['id'], 'Neighbours')['id'];
        $app->communities()->addMembers($owner['id'], $id, [$bob['username'], $carol['username']]);
        $create = fn (array $by, array $dev, array $with, bool $broadcast, string $kind = 'group') => $app->mls()->create(
            $by['id'], $dev['device_id'], $kind, array_map(static fn ($u) => $u[0]['username'], $with), 'Announcements',
            bin2hex(random_bytes(16)), self::blob(), array_combine(array_map(static fn ($u) => (string) $u[1]['row'], $with), array_map(static fn () => self::blob(200), $with)) ?: [],
            $id, $broadcast,
        );

        // Channels belong to a community; only its owner and admins create conversations
        // there, as groups, with community members only.
        $this->assertHttpError(422, fn () => $app->mls()->create($owner['id'], $oDev['device_id'], 'group', [$bob['username']], 'Loose', bin2hex(random_bytes(16)), self::blob(), [(string) $bDev['row'] => self::blob()], null, true));
        $this->assertHttpError(403, fn () => $create($bob, $bDev, [[$carol, $cDev]], true));
        $this->assertHttpError(422, fn () => $create($owner, $oDev, [[$outsider, $xDev]], true));
        $this->assertHttpError(422, fn () => $create($owner, $oDev, [[$bob, $bDev]], false, 'direct'));

        $channel = $create($owner, $oDev, [[$bob, $bDev]], true)['conversation'];
        self::assertSame($id, $channel['community_id']);
        self::assertTrue($channel['broadcast']);
        self::assertSame([$owner['id']], $channel['admins']);
        self::assertContains($channel['id'], $app->communities()->get($bob['id'], $id)['conversation_ids']);
        self::assertTrue($app->chat()->conversation($bob['id'], $channel['id'])['broadcast'], 'members see it is a channel');

        // Bob, a plain member, cannot change the channel's membership; the owner can, but
        // only with people already in the community.
        $this->assertHttpError(403, fn () => $app->mls()->commit($bob['id'], $bDev['device_id'], $channel['id'], 1, self::blob(), [(string) $cDev['row'] => self::blob()], [$carol['username']], []));
        $this->assertHttpError(422, fn () => $app->mls()->commit($owner['id'], $oDev['device_id'], $channel['id'], 1, self::blob(), [(string) $xDev['row'] => self::blob()], [$outsider['username']], []));
        $r = $app->mls()->commit($owner['id'], $oDev['device_id'], $channel['id'], 1, self::blob(), [(string) $cDev['row'] => self::blob()], [$carol['username']], []);
        self::assertContains($carol['id'], array_column($r['conversation']['members'], 'id'));

        // Bob may still send in the MLS group (sealed sends do not name him to the server);
        // the clients drop channel posts whose MLS sender is not in `admins`.
        $sent = $app->mls()->send($bob['id'], $bDev['device_id'], $channel['id'], 2, self::blob());
        self::assertSame('message', $sent['message']['kind']);

        // Promoting Bob shows up in the channel's admin list.
        $app->communities()->setRole($owner['id'], $id, $bob['username'], 'admin');
        self::assertSame([$owner['id'], $bob['id']], $app->chat()->conversation($carol['id'], $channel['id'])['admins']);
    }

    public function testLeavingTheCommunityLeavesItsConversations(): void
    {
        $app = $this->appWithDatabase();
        $owner = $this->makeUser('owner');
        $bob = $this->makeUser('bob');
        $oDev = $this->addDevice($owner);
        $bDev = $this->addDevice($bob);
        $id = $app->communities()->create($owner['id'], 'Climbers')['id'];
        $app->communities()->addMembers($owner['id'], $id, [$bob['username']]);
        $cid = $app->mls()->create($owner['id'], $oDev['device_id'], 'group', [$bob['username']], 'Crag talk', bin2hex(random_bytes(16)), self::blob(), [(string) $bDev['row'] => self::blob(200)], $id)['conversation']['id'];
        $outside = $app->mls()->create($owner['id'], $oDev['device_id'], 'group', [$bob['username']], 'Not in it', bin2hex(random_bytes(16)), self::blob(), [(string) $bDev['row'] => self::blob(200)])['conversation']['id'];

        $app->communities()->removeMember($owner['id'], $id, $bob['username']);

        $this->assertHttpError(404, fn () => $app->mls()->send($bob['id'], $bDev['device_id'], $cid, 1, self::blob()));
        $this->assertHttpError(404, fn () => $app->communities()->get($bob['id'], $id));
        // His leaf is now stale: any member may drop it without admin rights.
        $r = $app->mls()->commit($owner['id'], $oDev['device_id'], $cid, 1, self::blob(), [], [], [], [$bDev['row']]);
        self::assertSame(2, $r['conversation']['current_epoch']);
        // Conversations outside the community are untouched.
        $sent = $app->mls()->send($bob['id'], $bDev['device_id'], $outside, 1, self::blob());
        self::assertSame('message', $sent['message']['kind']);
    }
}
