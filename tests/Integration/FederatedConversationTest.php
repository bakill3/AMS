<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\Federation\DeliveryWorker;
use Deost\Ams\Federation\FederatedConversations;
use Deost\Ams\Federation\Federation;
use Deost\Ams\Federation\Outbox;
use Deost\Ams\Federation\OutboxDelivery;
use Deost\Ams\Federation\Peers;
use Deost\Ams\Federation\Transport;
use Deost\Ams\Http\HttpError;
use Deost\Ams\Http\Request;
use Deost\Ams\Mls\DeliveryService;
use Deost\Ams\Mls\KeyPackageThrottle;
use Deost\Ams\Support\Database;

/**
 * A conversation between alice on a.test and bob on b.test. Both servers share one
 * database (and so one transparency log), but each keeps its own conversation row:
 * a.test hosts the origin, b.test a mirror. The transport hands each signed request
 * straight to the other server's code, the way it would arrive over HTTPS.
 *
 * The MLS payloads are random bytes: servers never parse them, so the test checks
 * what the servers do with them (ordering, fan-out, who may say what), not MLS.
 */
final class FederatedConversationTest extends IntegrationTestCase
{
    /** @var array<string, array{federation: Federation, federated: FederatedConversations, mls: DeliveryService}> */
    private array $servers = [];

    /** When false, the transport behaves as if the peer were down. */
    private bool $online = true;

    /** @var (\Closure(array<string, mixed>): array<string, mixed>)|null rewrites a key package reply on its way back */
    private ?\Closure $tamperKeyPackages = null;

    protected function setUp(): void
    {
        parent::setUp();
        $app = $this->appWithDatabase();
        $app->redis()->del('ams:fed:doc:a.test', 'ams:fed:doc:b.test', 'ams:rl:fed-doc:a.test', 'ams:rl:fed-doc:b.test', 'ams:rl:fed-first:0.0.0.0', 'ams:rl:kp:ha.test:all', 'ams:rl:kp:hb.test:all');
        $app->pdo()->exec("DELETE FROM federation_peers WHERE host IN ('a.test', 'b.test')");
        $app->pdo()->exec('DELETE FROM federation_outbox');
    }

    /** @return array{federation: Federation, federated: FederatedConversations, delivery: OutboxDelivery, mls: DeliveryService} */
    private function server(string $host): array
    {
        if (!isset($this->servers[$host])) {
            $app = $this->appWithDatabase();
            $federation = new Federation($host, $app->transparency(), $app->suitePolicy(), $app->users(), $app->devices(), new Peers($app->pdo()), $this->transport(), $app->redis(), true);
            $delivery = new OutboxDelivery($federation, new Outbox($app->pdo()));
            $federated = new FederatedConversations($federation, $app->conversations(), $app->messages(), $app->devices(), $app->users(), new Outbox($app->pdo()), $app->events(), $delivery, $app->keyPackageThrottle(), $app->rateLimiter());
            $mls = new DeliveryService($app->devices(), $app->users(), $app->conversations(), $app->messages(), $app->transparency(), $app->events(), $app->chat(), $federated, null, $app->keyPackageThrottle(), $app->rateLimiter());
            $this->servers[$host] = ['federation' => $federation, 'federated' => $federated, 'delivery' => $delivery, 'mls' => $mls];
        }

        return $this->servers[$host];
    }

    private function transport(): Transport
    {
        return new class($this) implements Transport {
            public function __construct(private readonly FederatedConversationTest $test)
            {
            }

            public function request(string $method, string $url, array $headers = [], string $body = ''): array
            {
                return $this->test->deliver($method, $url, $headers, $body);
            }
        };
    }

    /**
     * Route a request the way the HTTP kernel would for the federation endpoints.
     *
     * @param array<string, string> $headers
     * @return array{status: int, body: string}
     */
    public function deliver(string $method, string $url, array $headers, string $body): array
    {
        if (!$this->online) {
            throw new \Deost\Ams\Federation\FederationException('connection refused');
        }
        $parts = parse_url($url);
        $host = (string) ($parts['host'] ?? '');
        $path = (string) ($parts['path'] ?? '/');
        $query = [];
        parse_str((string) ($parts['query'] ?? ''), $query);
        $server = ['REQUEST_URI' => $path . (isset($parts['query']) ? '?' . $parts['query'] : ''), 'HTTP_HOST' => $host];
        foreach ($headers as $name => $value) {
            $server['HTTP_' . strtoupper(str_replace('-', '_', $name))] = $value;
        }
        $target = $this->server($host);
        $request = new Request($method, $path, $query, [], $server, $body);
        $json = json_decode($body, true);
        $json = is_array($json) ? $json : [];
        try {
            if ($path === '/.well-known/ams') {
                $out = $target['federation']->document();
            } elseif (preg_match('#^/api/federation/users/([^/]+)$#', $path, $m) === 1) {
                $target['federation']->authenticate($request);
                $out = $target['federation']->describeUser(rawurldecode($m[1]), (int) ($query['since'] ?? 0));
            } elseif ($path === '/api/federation/log') {
                $peer = $target['federation']->authenticate($request);
                $out = $target['federation']->describeLog((int) $query['start'], (int) $query['end'], isset($query['tree_size']) ? (int) $query['tree_size'] : null, $peer);
            } elseif ($path === '/api/federation/key-packages') {
                $out = $target['federated']->receiveKeyPackageClaim($target['federation']->authenticate($request), $json['usernames'] ?? []);
                $out = $this->tamperKeyPackages !== null ? ($this->tamperKeyPackages)($out) : $out;
            } elseif ($path === '/api/federation/conversations') {
                $out = $target['federated']->receiveConversation($target['federation']->authenticate($request), $json);
            } elseif (preg_match('#^/api/federation/conversations/(\d+)/events$#', $path, $m) === 1) {
                $out = $target['federated']->receiveEvent($target['federation']->authenticate($request), (int) $m[1], $json);
            } elseif (preg_match('#^/api/federation/conversations/(\d+)/messages$#', $path, $m) === 1) {
                $out = $target['federated']->receiveForward($target['federation']->authenticate($request), (int) $m[1], $json);
            } else {
                return ['status' => 404, 'body' => '{}'];
            }
        } catch (HttpError $e) {
            return ['status' => $e->status, 'body' => json_encode(['error' => $e->getMessage()], JSON_THROW_ON_ERROR)];
        }

        return ['status' => 200, 'body' => json_encode($out, JSON_THROW_ON_ERROR)];
    }

    /** @return array{id: int, device_id: string, row: int} */
    private function addDevice(array $user, bool $withPackages = true): array
    {
        $device = $this->registerMlsDevice($user);
        if ($withPackages) {
            $this->appWithDatabase()->mls()->publishKeyPackages($user['id'], $device['device_id'], [base64_encode(random_bytes(300)), base64_encode(random_bytes(300))]);
        }

        return ['id' => $device['id'], 'device_id' => $device['device_id'], 'row' => $device['row']];
    }

    /**
     * alice@a.test opens a direct conversation with bob@b.test.
     *
     * @return array{alice: array<string, mixed>, bob: array<string, mixed>, aDev: array{id: int, device_id: string, row: int}, bDev: array{id: int, device_id: string, row: int}, origin: int, mirror: int}
     */
    private function openConversation(?string $conversationUid = null): array
    {
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $aDev = $this->addDevice($alice);
        $bDev = $this->addDevice($bob);
        $a = $this->server('a.test');
        $address = "{$bob['username']}@b.test";

        // Key packages are claimed through bob's server, for devices his log binds.
        $claim = $a['mls']->claimKeyPackages($alice['id'], [$address]);
        self::assertSame(["{$address}/{$bDev['device_id']}"], array_column($claim['devices'], 'id'));
        self::assertNotNull($claim['devices'][0]['key_package']);

        $created = $a['mls']->create($alice['id'], $aDev['device_id'], 'direct', [$address], null, bin2hex(random_bytes(16)), self::blob(), ["{$address}/{$bDev['device_id']}" => self::blob(200)], null, false, $conversationUid);
        $origin = (int) $created['conversation']['id'];
        $mirror = $this->appWithDatabase()->conversations()->findByOrigin('a.test', $origin);
        self::assertNotNull($mirror, 'the announcement reached b.test');

        return ['alice' => $alice, 'bob' => $bob, 'aDev' => $aDev, 'bDev' => $bDev, 'origin' => $origin, 'mirror' => $mirror];
    }

    public function testAConversationIsMirroredWithItsWelcomeAndMembers(): void
    {
        $s = $this->openConversation();
        $app = $this->appWithDatabase();
        $repo = $app->conversations();

        // The origin lists bob as a remote member it verified, with the device it welcomed.
        $remote = $repo->remoteMembers($s['origin']);
        self::assertSame(["{$s['bob']['username']}@b.test"], array_column($remote, 'address'));
        self::assertTrue($remote[0]['verified']);
        self::assertSame(base64_encode($s['bob']['box_public']), $remote[0]['box_public']);
        self::assertSame([$s['bDev']['device_id']], array_column($repo->remoteDevices($s['origin']), 'device_id'));
        self::assertSame([$s['alice']['id']], $repo->memberIds($s['origin']));

        // The mirror has bob as the local member, alice as remote, and bob's Welcome.
        self::assertSame([$s['bob']['id']], $repo->memberIds($s['mirror']));
        $mirrored = $repo->remoteMembers($s['mirror']);
        self::assertSame(["{$s['alice']['username']}@a.test"], array_column($mirrored, 'address'));
        self::assertFalse($mirrored[0]['verified'], 'keys told by the origin are not trusted yet');
        $welcomes = $this->server('b.test')['mls']->welcomes($s['bob']['id'], $s['bDev']['device_id']);
        self::assertCount(1, $welcomes);
        self::assertSame($s['mirror'], (int) $welcomes[0]['conversation_id']);

        // Opening it proves alice's keys against her own server's log.
        $this->server('b.test')['federated']->verifyPending($s['mirror']);
        self::assertTrue($repo->remoteMembers($s['mirror'])[0]['verified']);

        // Bob sees it in his inbox, marked as hosted on a.test.
        $seen = $app->chat()->conversation($s['bob']['id'], $s['mirror']);
        self::assertSame('a.test', $seen['origin_host']);
        self::assertSame(["{$s['alice']['username']}@a.test"], array_column($seen['remote_members'], 'address'));
        self::assertSame(0, $app->pdo()->query('SELECT COUNT(*) FROM federation_outbox')->fetchColumn() + 0, 'nothing left queued');
    }

    public function testTheMirrorKeepsTheConversationUidAndHandsItToTheJoiningDevice(): void
    {
        $uid = bin2hex(random_bytes(16));
        $s = $this->openConversation($uid);
        $app = $this->appWithDatabase();
        self::assertSame($uid, $app->chat()->conversation($s['alice']['id'], $s['origin'])['conversation_uid']);
        $seen = $app->chat()->conversation($s['bob']['id'], $s['mirror']);
        self::assertSame($uid, $seen['conversation_uid']);
        self::assertSame('a.test', $seen['origin_host'], 'the group is bound to the origin host');
        $welcome = $this->server('b.test')['mls']->welcomes($s['bob']['id'], $s['bDev']['device_id'])[0];
        self::assertSame($uid, $welcome['conversation_uid']);
        self::assertSame('a.test', $welcome['origin_host']);
    }

    public function testAnAnnouncementFromAnOlderServerHasNoUidAndAMalformedOneIsRefused(): void
    {
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $this->addDevice($bob);
        $b = $this->server('b.test')['federated'];
        $this->server('a.test');
        $announce = fn (array $extra) => $b->receiveConversation('a.test', [
            'origin_id' => random_int(900000, 2000000000), 'kind' => 'direct', 'group_id' => bin2hex(random_bytes(16)), 'epoch' => 1, 'created_by' => "{$alice['username']}@a.test",
            'members' => [
                ['address' => "{$alice['username']}@a.test", 'display_name' => 'Alice', 'box_public' => base64_encode($alice['box_public']), 'sign_public' => base64_encode($alice['sign_public']), 'joined_epoch' => 1],
                ['address' => "{$bob['username']}@b.test", 'display_name' => 'Bob', 'box_public' => base64_encode($bob['box_public']), 'sign_public' => base64_encode($bob['sign_public']), 'joined_epoch' => 1],
            ],
            'commit' => ['id' => 1, 'blob' => self::blob()],
        ] + $extra)['id'];

        $legacy = $announce([]);
        self::assertNull($this->appWithDatabase()->chat()->conversation($bob['id'], $legacy)['conversation_uid']);
        $this->assertHttpError(422, fn () => $announce(['conversation_uid' => 'not-a-uid']));
    }

    public function testMessagesTravelBothWaysThroughTheOrigin(): void
    {
        $s = $this->openConversation();
        $a = $this->server('a.test');
        $b = $this->server('b.test');
        $messages = $this->appWithDatabase()->messages();

        // Bob writes on the mirror; the origin orders it and both keep a copy.
        $fromBob = self::blob();
        $sent = $b['mls']->send($s['bob']['id'], $s['bDev']['device_id'], $s['mirror'], 1, $fromBob);
        self::assertSame($s['bob']['id'], $sent['message']['sender_id']);
        $atOrigin = $messages->latest($s['origin'], 10);
        $originRow = array_values(array_filter($atOrigin, static fn ($r) => $r['kind'] === 'message'))[0];
        self::assertSame("{$s['bob']['username']}@b.test", $originRow['sender_address']);
        self::assertNull($originRow['sender_id']);
        self::assertSame($fromBob, base64_encode($originRow['ciphertext']));
        self::assertSame((int) $originRow['id'], (int) $messages->find((int) $sent['message']['id'])['origin_message_id']);

        // Alice answers on the origin; it is fanned out to the mirror.
        $fromAlice = self::blob();
        $answer = $a['mls']->send($s['alice']['id'], $s['aDev']['device_id'], $s['origin'], 1, $fromAlice);
        $mirrored = $messages->findByOrigin($s['mirror'], (int) $answer['message']['id']);
        self::assertNotNull($mirrored);
        self::assertSame("{$s['alice']['username']}@a.test", $mirrored['sender_address']);
        self::assertSame($fromAlice, base64_encode($mirrored['ciphertext']));

        // A second delivery of the same event is absorbed, not duplicated.
        $event = ['kind' => 'message', 'id' => (int) $answer['message']['id'], 'epoch' => 1, 'sender' => "{$s['alice']['username']}@a.test", 'blob' => $fromAlice];
        $b['federated']->receiveEvent('a.test', $s['origin'], $event);
        $count = $this->appWithDatabase()->pdo()->prepare('SELECT COUNT(*) FROM messages WHERE conversation_id = ? AND origin_message_id = ?');
        $count->execute([$s['mirror'], (int) $answer['message']['id']]);
        self::assertSame(1, (int) $count->fetchColumn());

        // A stale epoch is refused at the origin and the refusal reaches bob.
        $this->assertHttpError(409, fn () => $b['mls']->send($s['bob']['id'], $s['bDev']['device_id'], $s['mirror'], 0, self::blob()));
    }

    public function testCommitsFromTheMirrorAreOrderedAtTheOriginAndMembershipStaysThere(): void
    {
        $s = $this->openConversation();
        $a = $this->server('a.test');
        $b = $this->server('b.test');
        $repo = $this->appWithDatabase()->conversations();

        // Bob re-keys (a self-update). Both rows move to epoch 2.
        $result = $b['mls']->commit($s['bob']['id'], $s['bDev']['device_id'], $s['mirror'], 1, self::blob(), [], [], []);
        self::assertSame(2, (int) $result['conversation']['current_epoch']);
        self::assertSame(2, (int) $repo->find($s['origin'])['current_epoch']);

        // A commit that would race from the old epoch loses at the origin.
        $this->assertHttpError(409, fn () => $b['mls']->commit($s['bob']['id'], $s['bDev']['device_id'], $s['mirror'], 1, self::blob(), [], [], []));

        // Adding or removing people is decided on the origin server only.
        $carol = $this->makeUser('carol');
        $this->assertHttpError(403, fn () => $b['mls']->commit($s['bob']['id'], $s['bDev']['device_id'], $s['mirror'], 2, self::blob(), [], [$carol['username']], []));

        // Alice re-keys on the origin; the mirror follows.
        $a['mls']->commit($s['alice']['id'], $s['aDev']['device_id'], $s['origin'], 2, self::blob(), [], [], []);
        self::assertSame(3, (int) $repo->find($s['mirror'])['current_epoch']);
    }

    public function testARevokedRemoteDeviceBlocksSendingUntilACommitDropsIt(): void
    {
        $s = $this->openConversation();
        $a = $this->server('a.test');
        $b = $this->server('b.test');
        $repo = $this->appWithDatabase()->conversations();
        $bobDevice = "{$s['bob']['username']}@b.test/{$s['bDev']['device_id']}";

        $b['mls']->revokeDevice($s['bob']['id'], $s['bDev']['device_id']);
        self::assertSame(1, (int) $repo->find($s['origin'])['rotation_required'], 'b.test told the origin');
        self::assertTrue($repo->remoteDevices($s['origin'])[0]['revoked']);
        $this->assertHttpError(409, fn () => $a['mls']->send($s['alice']['id'], $s['aDev']['device_id'], $s['origin'], 1, self::blob()));
        self::assertSame([$bobDevice], array_column($this->appWithDatabase()->chat()->conversation($s['alice']['id'], $s['origin'])['stale_devices'], 'id'));

        // A device that is not revoked cannot be dropped from another server.
        $this->assertHttpError(422, fn () => $a['mls']->commit($s['alice']['id'], $s['aDev']['device_id'], $s['origin'], 1, self::blob(), [], [], [], ['someone@b.test/' . bin2hex(random_bytes(16))]));

        $a['mls']->commit($s['alice']['id'], $s['aDev']['device_id'], $s['origin'], 1, self::blob(), [], [], [], [$bobDevice]);
        self::assertSame(0, (int) $repo->find($s['origin'])['rotation_required']);
        self::assertSame([], $repo->remoteDevices($s['origin']));
        self::assertSame(2, (int) $repo->find($s['mirror'])['current_epoch']);
        self::assertSame([], $repo->devicesIn($s['mirror']), 'the mirror dropped the leaf too');
        $a['mls']->send($s['alice']['id'], $s['aDev']['device_id'], $s['origin'], 2, self::blob());
    }

    public function testAnOriginSpeaksForRevocationsOnlyInItsOwnConversations(): void
    {
        $s = $this->openConversation();
        $repo = $this->appWithDatabase()->conversations();
        $alice = "{$s['alice']['username']}@a.test";
        self::assertSame('a.test', $repo->find($s['mirror'])['origin_host']);

        // Another origin reporting alice's device revoked does not reach a.test's conversation.
        self::assertSame([], $repo->markRemoteDeviceRevoked($alice, $s['aDev']['device_id'], 'c.test'));
        self::assertFalse($repo->remoteDevices($s['mirror'])[0]['revoked']);

        self::assertSame([$s['mirror']], $repo->markRemoteDeviceRevoked($alice, $s['aDev']['device_id'], 'a.test'));
        self::assertTrue($repo->remoteDevices($s['mirror'])[0]['revoked']);
    }

    public function testDeliveriesWaitInOrderWhileThePeerIsDown(): void
    {
        $s = $this->openConversation();
        $a = $this->server('a.test');
        $messages = $this->appWithDatabase()->messages();

        $this->online = false;
        $first = $a['mls']->send($s['alice']['id'], $s['aDev']['device_id'], $s['origin'], 1, self::blob());
        $second = $a['mls']->send($s['alice']['id'], $s['aDev']['device_id'], $s['origin'], 1, self::blob());
        self::assertSame(2, $a['delivery']->pending());
        self::assertNull($messages->findByOrigin($s['mirror'], (int) $first['message']['id']));

        // Back online, but the first row is not due yet: nothing may overtake it.
        $this->online = true;
        self::assertSame(['sent' => 0, 'failed' => 0, 'dropped' => 0], $a['delivery']->deliver());
        $this->appWithDatabase()->pdo()->exec('UPDATE federation_outbox SET next_attempt_at = NOW(3)');
        self::assertSame(2, $a['delivery']->deliver()['sent']);
        $one = $messages->findByOrigin($s['mirror'], (int) $first['message']['id']);
        $two = $messages->findByOrigin($s['mirror'], (int) $second['message']['id']);
        self::assertNotNull($one);
        self::assertNotNull($two);
        self::assertLessThan((int) $two['id'], (int) $one['id'], 'delivered in the order they were sent');
    }

    public function testAPeerDownForHoursStillGetsItsDeliveries(): void
    {
        $s = $this->openConversation();
        $a = $this->server('a.test');
        $pdo = $this->appWithDatabase()->pdo();

        // Down for three hours: the row has been retried every few minutes all along.
        $this->online = false;
        $sent = $a['mls']->send($s['alice']['id'], $s['aDev']['device_id'], $s['origin'], 1, self::blob());
        $pdo->exec('UPDATE federation_outbox SET attempts = 39, created_at = NOW(3) - INTERVAL 3 HOUR, next_attempt_at = NOW(3)');
        self::assertSame(['sent' => 0, 'failed' => 1, 'dropped' => 0], $a['delivery']->deliver(), 'an outage of hours is waited out');

        $this->online = true;
        $pdo->exec('UPDATE federation_outbox SET next_attempt_at = NOW(3)');
        self::assertSame(1, $a['delivery']->deliver()['sent']);
        self::assertNotNull($this->appWithDatabase()->messages()->findByOrigin($s['mirror'], (int) $sent['message']['id']));
    }

    public function testTheBacklogShowsHowLongEachPeerHasBeenWaiting(): void
    {
        $s = $this->openConversation();
        $a = $this->server('a.test');
        $pdo = $this->appWithDatabase()->pdo();
        self::assertSame([], $a['delivery']->backlog());

        $this->online = false;
        $a['mls']->send($s['alice']['id'], $s['aDev']['device_id'], $s['origin'], 1, self::blob());
        $a['mls']->send($s['alice']['id'], $s['aDev']['device_id'], $s['origin'], 1, self::blob());
        $pdo->exec('UPDATE federation_outbox SET created_at = NOW(3) - INTERVAL 2 HOUR, next_attempt_at = NOW(3)');
        $a['delivery']->deliver();

        $backlog = $a['delivery']->backlog();
        self::assertCount(1, $backlog);
        self::assertSame('b.test', $backlog[0]['host']);
        self::assertSame(2, $backlog[0]['pending']);
        self::assertGreaterThanOrEqual(7200, $backlog[0]['oldest_seconds']);
        self::assertLessThan(7300, $backlog[0]['oldest_seconds']);
        self::assertGreaterThanOrEqual(1, $backlog[0]['attempts']);
        self::assertNotNull($backlog[0]['last_error']);

        $this->online = true;
        $pdo->exec('UPDATE federation_outbox SET next_attempt_at = NOW(3)');
        $a['delivery']->deliver();
        self::assertSame([], $a['delivery']->backlog());
    }

    public function testTheWorkerReconnectsAfterTheDatabaseRestarts(): void
    {
        $s = $this->openConversation();
        $a = $this->server('a.test');
        $app = $this->appWithDatabase();

        // The worker's connection is closed by the server, as a database restart does.
        $doomed = Database::connect();
        $app->pdo()->exec('KILL ' . (int) $doomed->query('SELECT CONNECTION_ID()')->fetchColumn());
        $connections = [new OutboxDelivery($a['federation'], new Outbox($doomed)), $a['delivery']];
        $said = [];
        $worker = new DeliveryWorker(static function () use (&$connections) {
            return array_shift($connections);
        }, static function (string $line) use (&$said): void {
            $said[] = $line;
        });

        $this->online = false;
        $a['mls']->send($s['alice']['id'], $s['aDev']['device_id'], $s['origin'], 1, self::blob());
        $this->online = true;
        $app->pdo()->exec('UPDATE federation_outbox SET next_attempt_at = NOW(3)');

        self::assertFalse($worker->pass(), 'the dead connection fails the pass');
        self::assertStringContainsString('database or Redis unavailable', $said[0]);
        self::assertTrue($worker->pass(), 'the next pass connects again');
        self::assertSame([], $connections, 'a new delivery service was built');
        self::assertSame(0, $a['delivery']->pending(), 'and it delivered what was queued');
    }

    public function testADeliveryIsDroppedOnlyAfterAWeekOfFailures(): void
    {
        $s = $this->openConversation();
        $a = $this->server('a.test');
        $pdo = $this->appWithDatabase()->pdo();

        $this->online = false;
        $a['mls']->send($s['alice']['id'], $s['aDev']['device_id'], $s['origin'], 1, self::blob());
        $pdo->exec('UPDATE federation_outbox SET attempts = 2000, created_at = NOW(3) - INTERVAL 7 DAY - INTERVAL 1 MINUTE, next_attempt_at = NOW(3)');
        self::assertSame(['sent' => 0, 'failed' => 0, 'dropped' => 1], $a['delivery']->deliver());
        self::assertSame(0, $a['delivery']->pending());
        $this->online = true;
    }

    public function testDeliveryFromARequestStopsAtItsTimeBudget(): void
    {
        $s = $this->openConversation();
        $a = $this->server('a.test');

        $this->online = false;
        for ($i = 0; $i < 3; $i++) {
            $a['mls']->send($s['alice']['id'], $s['aDev']['device_id'], $s['origin'], 1, self::blob());
        }
        $this->appWithDatabase()->pdo()->exec('UPDATE federation_outbox SET next_attempt_at = NOW(3)');
        $this->online = true;

        // Each send "takes" a second against a budget of 1.5: after two, the rest waits
        // for the worker, released rather than held under a lease.
        $now = 0.0;
        $clock = static function () use (&$now): float {
            return $now += 1.0;
        };
        $slow = new OutboxDelivery($a['federation'], new Outbox($this->appWithDatabase()->pdo()), $clock);
        self::assertSame(1, $slow->deliver(100, 1.5)['sent'], 'one send fits the budget; the queue is one stream');
        self::assertSame(2, $a['delivery']->pending());
        self::assertSame(2, $a['delivery']->deliver()['sent'], 'the rest is due at once, not after a lease');
    }

    public function testServersMaySpeakOnlyForTheirOwnMembersAndConversations(): void
    {
        $s = $this->openConversation();
        $a = $this->server('a.test')['federated'];

        // b.test cannot post as someone who does not live on b.test.
        $this->assertHttpError(403, fn () => $a->receiveForward('b.test', $s['origin'], ['kind' => 'message', 'epoch' => 1, 'sender' => "{$s['alice']['username']}@a.test", 'blob' => self::blob()]));
        $this->assertHttpError(403, fn () => $a->receiveForward('b.test', $s['origin'], ['kind' => 'message', 'epoch' => 1, 'sender' => 'mallory@b.test', 'blob' => self::blob()]));
        // A server with no member in the conversation does not learn it exists.
        $this->assertHttpError(404, fn () => $a->receiveForward('c.test', $s['origin'], ['kind' => 'message', 'epoch' => 1, 'sender' => 'eve@c.test', 'blob' => self::blob()]));
        // A sealed post needs a tag made with the group's delivery key.
        $this->assertHttpError(403, fn () => $a->receiveForward('b.test', $s['origin'], ['kind' => 'message', 'sealed' => true, 'mirror_id' => $s['mirror'], 'epoch' => 1, 'blob' => self::blob(), 'tag' => base64_encode(random_bytes(32))]));
        // Only a device's own home server can report it revoked.
        $this->assertHttpError(403, fn () => $a->receiveForward('b.test', $s['origin'], ['kind' => 'device-revoked', 'address' => "{$s['alice']['username']}@a.test", 'device_id' => $s['aDev']['device_id']]));
        // Events for a conversation come from its origin only.
        $this->assertHttpError(404, fn () => $this->server('b.test')['federated']->receiveEvent('c.test', $s['origin'], ['kind' => 'message', 'id' => 99, 'epoch' => 1, 'blob' => self::blob()]));
    }

    public function testSealedSenderPostsCrossServersWithoutNamingTheSender(): void
    {
        $s = $this->openConversation();
        $a = $this->server('a.test');
        $b = $this->server('b.test');
        $key = random_bytes(32);

        // Bob registers the delivery key on the mirror; the origin learns it too.
        $b['mls']->registerDeliveryKey($s['bob']['id'], $s['mirror'], 1, base64_encode($key));
        self::assertSame([$key], $this->appWithDatabase()->conversations()->deliveryKeys($s['origin'], 1));

        $blob = self::blob();
        $tag = base64_encode(sodium_crypto_auth(DeliveryService::sealedMessage($s['mirror'], 1, $blob), $key));
        $sent = $b['mls']->sendSealed($s['mirror'], 1, $blob, $tag);
        self::assertNull($sent['message']['sender_id']);
        $originRows = array_values(array_filter($this->appWithDatabase()->messages()->latest($s['origin'], 10), static fn ($r) => $r['kind'] === 'message'));
        self::assertCount(1, $originRows);
        self::assertNull($originRows[0]['sender_address'], 'the origin cannot tell who sent it');
        self::assertNull($originRows[0]['sender_id']);

        // The same post again is a replay.
        $this->assertHttpError(409, fn () => $b['mls']->sendSealed($s['mirror'], 1, $blob, $tag));
        unset($a);
    }

    public function testABogusDeliveryKeyFromAPeerDoesNotBlockSealedPosts(): void
    {
        $s = $this->openConversation();
        $a = $this->server('a.test');
        $b = $this->server('b.test');
        $this->appWithDatabase()->redis()->del("ams:rl:dk:hb.test:{$s['origin']}:1");

        // b.test (or one of its members) gets in first with bytes that are not the key.
        $bogus = random_bytes(32);
        $a['federated']->receiveForward('b.test', $s['origin'], ['kind' => 'delivery-key', 'epoch' => 1, 'key' => base64_encode($bogus)]);
        // Bob registers the real key through the mirror; the origin takes it as a second candidate.
        $key = random_bytes(32);
        $b['mls']->registerDeliveryKey($s['bob']['id'], $s['mirror'], 1, base64_encode($key));
        self::assertEqualsCanonicalizing([$bogus, $key], $this->appWithDatabase()->conversations()->deliveryKeys($s['origin'], 1));

        $blob = self::blob();
        $tag = base64_encode(sodium_crypto_auth(DeliveryService::sealedMessage($s['mirror'], 1, $blob), $key));
        self::assertNull($b['mls']->sendSealed($s['mirror'], 1, $blob, $tag)['message']['sender_id']);

        // A peer adds at most two candidates per epoch; repeating a held one is free.
        $a['federated']->receiveForward('b.test', $s['origin'], ['kind' => 'delivery-key', 'epoch' => 1, 'key' => base64_encode($bogus)]);
        $this->assertHttpError(409, fn () => $a['federated']->receiveForward('b.test', $s['origin'], ['kind' => 'delivery-key', 'epoch' => 1, 'key' => base64_encode(random_bytes(32))]));
    }

    public function testAMirrorDoesNotTrustKeysTheOriginMadeUp(): void
    {
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $this->addDevice($bob);
        $b = $this->server('b.test')['federated'];
        $this->server('a.test'); // pin a.test so b.test can look alice up

        // A malicious a.test announces a conversation naming alice with keys of its own.
        $forged = ['box_public' => base64_encode(random_bytes(32)), 'sign_public' => base64_encode(random_bytes(32))];
        $mirror = $b->receiveConversation('a.test', [
            'origin_id' => random_int(900000, 2000000000), 'kind' => 'direct', 'group_id' => bin2hex(random_bytes(16)), 'epoch' => 1, 'created_by' => "{$alice['username']}@a.test",
            'members' => [
                ['address' => "{$alice['username']}@a.test", 'display_name' => 'Alice', 'joined_epoch' => 1] + $forged,
                ['address' => "{$bob['username']}@b.test", 'display_name' => 'Bob', 'box_public' => base64_encode($bob['box_public']), 'sign_public' => base64_encode($bob['sign_public']), 'joined_epoch' => 1],
            ],
            'commit' => ['id' => 1, 'blob' => self::blob()],
        ])['id'];

        $b->verifyPending($mirror);
        $member = $this->appWithDatabase()->conversations()->remoteMembers($mirror)[0];
        self::assertFalse($member['verified'], "keys that alice's own log does not hold stay unproven");
        self::assertStringContainsString('do not match', (string) $member['verify_error']);
        // Bob's browser is told, through the conversation it opens.
        $seen = $this->appWithDatabase()->chat()->conversation($bob['id'], $mirror);
        self::assertFalse($seen['remote_members'][0]['verified']);
        self::assertNotNull($seen['remote_members'][0]['verify_error']);
    }

    public function testAStuckConversationDoesNotHoldUpOthersToTheSamePeer(): void
    {
        $first = $this->openConversation();
        $second = $this->openConversation();
        $a = $this->server('a.test');
        $pdo = $this->appWithDatabase()->pdo();

        $this->online = false;
        $a['mls']->send($first['alice']['id'], $first['aDev']['device_id'], $first['origin'], 1, self::blob());
        $this->online = true;
        // The first conversation's row is waiting out a retry; the second has news now.
        $sent = $a['mls']->send($second['alice']['id'], $second['aDev']['device_id'], $second['origin'], 1, self::blob());
        self::assertNotNull($this->appWithDatabase()->messages()->findByOrigin($second['mirror'], (int) $sent['message']['id']), 'the second conversation was not held up');
        self::assertSame(1, (int) $pdo->query('SELECT COUNT(*) FROM federation_outbox')->fetchColumn(), 'only the stuck row is left');
    }

    public function testTwoWorkersNeverSendTheSameRow(): void
    {
        $s = $this->openConversation();
        $a = $this->server('a.test');
        $outbox = new Outbox($this->appWithDatabase()->pdo());

        $this->online = false;
        $a['mls']->send($s['alice']['id'], $s['aDev']['device_id'], $s['origin'], 1, self::blob());
        $this->appWithDatabase()->pdo()->exec('UPDATE federation_outbox SET next_attempt_at = NOW(3)');

        $one = $outbox->claim('a.test');
        $two = $outbox->claim('a.test');
        self::assertCount(1, $one);
        self::assertSame([], $two, 'a claimed row is leased away from the second worker');
    }

    public function testKeyPackageClaimsAreLimitedOnBothServers(): void
    {
        $bob = $this->makeUser('bob');
        $bDev = $this->addDevice($bob);
        $this->appWithDatabase()->mls()->publishKeyPackages($bob['id'], $bDev['device_id'], array_map(static fn () => self::blob(300), range(1, 48)));
        $unclaimed = fn (): int => (int) $this->appWithDatabase()->pdo()->query("SELECT COUNT(*) FROM key_packages WHERE device_id = {$bDev['row']} AND claimed_at IS NULL")->fetchColumn();
        $a = $this->server('a.test');
        $b = $this->server('b.test');
        $address = "{$bob['username']}@b.test";

        // At the claimant's server: one account names one remote person a few times only.
        $alice = $this->makeUser('alice');
        for ($i = 0; $i < KeyPackageThrottle::PER_PERSON; $i++) {
            $a['mls']->claimKeyPackages($alice['id'], [$address]);
        }
        $this->assertHttpError(429, fn () => $a['mls']->claimKeyPackages($alice['id'], [$address]), 'the claimant server stops its own account');

        // At bob's server: a peer speaks for all its users, so it gets a wider limit per
        // person, and then it is refused there whichever of its accounts asks.
        for ($i = KeyPackageThrottle::PER_PERSON; $i < KeyPackageThrottle::PER_PEER_PERSON; $i++) {
            $b['federated']->receiveKeyPackageClaim('a.test', [$bob['username']]);
        }
        $this->assertHttpError(429, fn () => $b['federated']->receiveKeyPackageClaim('a.test', [$bob['username']]), 'the peer is over its limit for bob');
        $carol = $this->makeUser('carol');
        $this->assertHttpError(502, fn () => $a['mls']->claimKeyPackages($carol['id'], [$address]), 'another account of the same peer is refused by bob\'s server');

        // The refused claims took nothing, and another peer is not affected.
        self::assertSame(50 - KeyPackageThrottle::PER_PEER_PERSON, $unclaimed());
        self::assertNotNull($b['federated']->receiveKeyPackageClaim('c.test', [$bob['username']])['devices'][0]['key_package'] ?? null);
    }

    public function testForwardedMessagesAreRateLimitedPerServerAndConversation(): void
    {
        $s = $this->openConversation();
        $a = $this->server('a.test')['federated'];
        $redis = $this->appWithDatabase()->redis();
        $redis->del("ams:rl:fwd:b.test:{$s['origin']}", "ams:rl:fwd:c.test:{$s['origin']}");
        $forward = fn (): array => $a->receiveForward('b.test', $s['origin'], ['kind' => 'message', 'epoch' => 1, 'sender' => "{$s['bob']['username']}@b.test", 'blob' => self::blob()]);

        // Fill b.test's bucket for this conversation up to one below the limit cheaply,
        // then the last allowed forward and the first refused one go through for real.
        $redis->set("ams:rl:fwd:b.test:{$s['origin']}", (string) (DeliveryService::SEALED_PER_GROUP - 1), ['ex' => DeliveryService::SEALED_WINDOW]);
        self::assertArrayHasKey('message', $forward());
        $this->assertHttpError(429, $forward, 'over the per-server limit for this conversation');
        $redis->del("ams:rl:fwd:b.test:{$s['origin']}");
    }

    public function testAReplayedForwardIsRefused(): void
    {
        $s = $this->openConversation();
        $b = $this->server('b.test');
        $path = "/api/federation/conversations/{$s['origin']}/messages";
        $body = json_encode(['kind' => 'message', 'epoch' => 1, 'sender' => "{$s['bob']['username']}@b.test", 'blob' => self::blob()], JSON_THROW_ON_ERROR);
        $headers = $b['federation']->sign('a.test', 'POST', $path, $body) + ['Content-Type' => 'application/json'];

        self::assertSame(200, $this->deliver('POST', "http://a.test{$path}", $headers, $body)['status']);
        // The same signed request again, as someone on the network might resend it.
        self::assertSame(401, $this->deliver('POST', "http://a.test{$path}", $headers, $body)['status']);
        // And with the body changed under the old signature.
        $tampered = str_replace('"epoch":1', '"epoch":2', $body);
        $fresh = $b['federation']->sign('a.test', 'POST', $path, $body) + ['Content-Type' => 'application/json'];
        self::assertSame(401, $this->deliver('POST', "http://a.test{$path}", $fresh, $tampered)['status']);
    }

    public function testAMalformedAnnouncementIsRefusedBeforeAnythingIsStored(): void
    {
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $b = $this->server('b.test')['federated'];
        $aliceMember = ['address' => "{$alice['username']}@a.test", 'box_public' => base64_encode($alice['box_public']), 'sign_public' => base64_encode($alice['sign_public'])];
        $bobMember = ['address' => "{$bob['username']}@b.test"];
        $announce = static fn (array $change): array => $change + [
            'origin_id' => random_int(900000, 2000000000), 'kind' => 'group', 'group_id' => bin2hex(random_bytes(16)), 'epoch' => 1,
            'members' => [$aliceMember, $bobMember], 'commit' => ['id' => 1, 'blob' => self::blob()],
        ];
        $refused = function (int $status, string $message, array $change) use ($b, $announce): void {
            try {
                $b->receiveConversation('a.test', $announce($change));
                self::fail("Expected HTTP {$status}: {$message}");
            } catch (HttpError $e) {
                self::assertSame([$status, $message], [$e->status, $e->getMessage()]);
            }
        };

        $refused(422, 'Malformed conversation announcement.', ['origin_id' => 0]);
        $refused(422, 'Malformed conversation announcement.', ['group_id' => 'XYZ']);
        $refused(422, 'Malformed conversation announcement.', ['members' => 'everyone']);
        $refused(422, 'Malformed conversation announcement.', ['commit' => null]);
        $refused(422, 'Malformed member.', ['members' => [$aliceMember, ['address' => 7]]]);
        $refused(422, 'Malformed member keys.', ['members' => [['box_public' => base64_encode('short')] + $aliceMember, $bobMember]]);
        $refused(422, 'None of those members live on this server.', ['members' => [$aliceMember]]);
        $refused(403, 'The announcing server has no member in this conversation.', ['members' => [$bobMember]]);
        $refused(422, 'Malformed commit.', ['commit' => ['id' => 1, 'blob' => '%%%']]);
        self::assertSame([], $this->appWithDatabase()->conversations()->inbox($bob['id']), 'none of them left a conversation behind');
    }

    public function testAnAnnouncementIsIdempotentOnItsOriginId(): void
    {
        $s = $this->openConversation();
        $b = $this->server('b.test')['federated'];

        // The origin retries: the same conversation comes back, and the body is not read again.
        $again = $b->receiveConversation('a.test', ['origin_id' => $s['origin'], 'group_id' => str_repeat('0', 32), 'members' => [], 'commit' => []]);
        self::assertSame($s['mirror'], $again['id']);
        // The shape is still checked first.
        $this->assertHttpError(422, fn () => $b->receiveConversation('a.test', ['origin_id' => $s['origin']]));
    }

    public function testOnlyDevicesTheLogVouchesForAreClaimed(): void
    {
        $alice = $this->makeUser('alice');
        $bob = $this->makeUser('bob');
        $this->addDevice($alice);
        $bDev = $this->addDevice($bob);
        $a = $this->server('a.test');
        $address = "{$bob['username']}@b.test";
        $this->tamperKeyPackages = static function (array $reply) use ($bob, $bDev): array {
            $honest = $reply['devices'][0];
            $reply['devices'][] = ['device_id' => bin2hex(random_bytes(16))] + $honest; // a device of b.test's own
            $reply['devices'][] = ['mls_signature_public' => base64_encode(random_bytes(32))] + $honest; // a swapped key
            $reply['devices'][] = ['username' => $bob['username'], 'device_id' => $bDev['device_id']]; // malformed
            $reply['devices'][] = 'not a device';

            return $reply;
        };

        $claim = $a['mls']->claimKeyPackages($alice['id'], [$address]);
        self::assertSame(["{$address}/{$bDev['device_id']}"], array_column($claim['devices'], 'id'));
        self::assertTrue($claim['devices'][0]['remote']);
        self::assertSame($address, $claim['devices'][0]['address']);
    }
}
