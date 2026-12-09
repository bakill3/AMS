<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\Federation\Federation;
use Deost\Ams\Federation\FederationException;
use Deost\Ams\Federation\Peers;
use Deost\Ams\Federation\Transport;
use Deost\Ams\Http\HttpError;
use Deost\Ams\Http\Request;
use Deost\Ams\Transparency\TransparencyLog;
use Deost\Ams\Transparency\Witness;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * Two servers, a.test and b.test, built on the same database so one transparency log
 * stands in for both. The transport hands each request straight to the other server's
 * code, the way a peer would receive it over HTTPS, and can tamper with answers.
 */
final class FederationTest extends IntegrationTestCase
{
    /** @var array<string, Federation> */
    private array $servers = [];

    /** @var callable(string, array<string, mixed>): array<string, mixed>|null */
    private $tamper = null;

    /** @var callable(string, array<string, string>): void|null */
    private $recorder = null;

    /** @var array<string, list<string>> witness keys a.test's operator trusts per peer */
    private array $trustedByA = [];

    private function server(string $host): Federation
    {
        if (!isset($this->servers[$host])) {
            $app = $this->appWithDatabase();
            // Each test starts with fresh per-peer windows; otherwise lookups from earlier
            // tests in the same minute count against this one.
            $app->redis()->del(
                "ams:fed:doc:a.test", "ams:fed:doc:b.test", 'ams:rl:fed-doc:a.test', 'ams:rl:fed-doc:b.test', 'ams:rl:fed-first:0.0.0.0',
                'ams:rl:fed-user:a.test', 'ams:rl:fed-user:b.test', 'ams:rl:fed-log:a.test', 'ams:rl:fed-log:b.test',
            );
            $app->pdo()->exec("DELETE FROM federation_peers WHERE host IN ('a.test', 'b.test')");
            $this->servers[$host] = new Federation($host, $app->transparency(), $app->suitePolicy(), $app->users(), $app->devices(), new Peers($app->pdo()), $this->transport(), $app->redis(), true, trustedWitnesses: $host === 'a.test' ? $this->trustedByA : []);
        }

        return $this->servers[$host];
    }

    private function transport(): Transport
    {
        return new class($this) implements Transport {
            public function __construct(private readonly FederationTest $test)
            {
            }

            public function request(string $method, string $url, array $headers = [], string $body = ''): array
            {
                return $this->test->deliver($method, $url, $headers, $body);
            }
        };
    }

    /**
     * @param array<string, string> $headers
     * @return array{status: int, body: string}
     */
    public function deliver(string $method, string $url, array $headers, string $body): array
    {
        $parts = parse_url($url);
        $host = (string) ($parts['host'] ?? '');
        $path = (string) ($parts['path'] ?? '/');
        $query = [];
        parse_str((string) ($parts['query'] ?? ''), $query);
        $server = ['REQUEST_URI' => $path . (isset($parts['query']) ? '?' . $parts['query'] : ''), 'HTTP_HOST' => $host];
        foreach ($headers as $name => $value) {
            $server['HTTP_' . strtoupper(str_replace('-', '_', $name))] = $value;
        }
        if ($this->recorder !== null) {
            ($this->recorder)($url, $headers);
        }
        $target = $this->server($host);
        try {
            if ($path === '/.well-known/ams') {
                $out = $target->document();
            } elseif (preg_match('#^/api/federation/users/([^/]+)$#', $path, $m) === 1) {
                $peer = $target->authenticate(new Request($method, $path, $query, [], $server, $body));
                $out = $target->describeUser(rawurldecode($m[1]), (int) ($query['since'] ?? 0), $peer);
            } elseif ($path === '/api/federation/log') {
                $peer = $target->authenticate(new Request($method, $path, $query, [], $server, $body));
                $out = $target->describeLog((int) $query['start'], (int) $query['end'], isset($query['tree_size']) ? (int) $query['tree_size'] : null, $peer);
            } else {
                return ['status' => 404, 'body' => '{}'];
            }
        } catch (HttpError $e) {
            return ['status' => $e->status, 'body' => json_encode(['error' => $e->getMessage()], JSON_THROW_ON_ERROR)];
        }
        if ($this->tamper !== null) {
            $out = ($this->tamper)($path, $out);
        }

        return ['status' => 200, 'body' => json_encode($out, JSON_THROW_ON_ERROR)];
    }

    public function testTheServerDocumentIsSignedByTheLogKey(): void
    {
        $doc = $this->server('a.test')->document();
        self::assertSame('a.test', $doc['host']);
        self::assertContains('MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519', $doc['ciphersuites']);
        $body = $doc;
        unset($body['signature']);
        ksort($body);
        self::assertTrue(sodium_crypto_sign_verify_detached(
            base64_decode($doc['signature'], true) ?: '',
            Federation::DOC_CONTEXT . json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
            base64_decode($doc['log_public_key'], true) ?: '',
        ));
    }

    public function testARemoteUserIsLookedUpAndProvenAgainstTheirLog(): void
    {
        $bob = $this->makeUser('bob');
        $device = $this->registerMlsDevice($bob, 'phone');
        $a = $this->server('a.test');

        $found = $a->lookup("{$bob['username']}@b.test");
        self::assertSame("{$bob['username']}@b.test", $found['address']);
        self::assertSame(base64_encode($bob['box_public']), $found['user']['box_public']);
        self::assertSame(base64_encode($bob['sign_public']), $found['user']['sign_public']);
        self::assertSame([$device['device_id']], array_column($found['devices'], 'device_id'));
        self::assertGreaterThan(0, $found['log']['tree_size']);

        // The peer is pinned with the head seen; the next lookup carries a consistency proof.
        $peers = new Peers($this->appWithDatabase()->pdo());
        $pinned = $peers->find('b.test');
        self::assertNotNull($pinned);
        self::assertSame($found['log']['tree_size'], $pinned['tree_size']);
        $carol = $this->makeUser('carol');
        $again = $a->lookup("{$carol['username']}@b.test");
        self::assertGreaterThan($found['log']['tree_size'], $again['log']['tree_size']);

        // Looking the user up on the wrong server is a plain miss, and an unknown name a 404.
        $this->expectException(FederationException::class);
        $this->expectExceptionMessage('No one called nobody_here on b.test');
        $a->lookup('nobody_here@b.test');
    }

    public function testKeysTheLogDoesNotVouchForAreRefused(): void
    {
        $bob = $this->makeUser('bob');
        $a = $this->server('a.test');
        $a->lookup("{$bob['username']}@b.test"); // pin first, honestly

        $this->tamper = static function (string $path, array $out): array {
            if (str_contains($path, '/api/federation/users/')) {
                $out['user']['box_public'] = base64_encode(random_bytes(32)); // a swapped key, log unchanged
            }

            return $out;
        };
        try {
            $a->lookup("{$bob['username']}@b.test");
            self::fail('A key the log does not vouch for was accepted.');
        } catch (FederationException $e) {
            self::assertStringContainsString('does not vouch', $e->getMessage());
        }

        $this->tamper = static function (string $path, array $out): array {
            if (str_contains($path, '/api/federation/users/')) {
                $out['devices'][] = ['device_id' => bin2hex(random_bytes(16)), 'mls_signature_public' => base64_encode(random_bytes(32)), 'label' => 'ghost'];
            }

            return $out;
        };
        try {
            $a->lookup("{$bob['username']}@b.test");
            self::fail('A device the log does not vouch for was accepted.');
        } catch (FederationException $e) {
            self::assertStringContainsString('device', $e->getMessage());
        }

        $this->tamper = static function (string $path, array $out): array {
            if (str_contains($path, '/api/federation/users/')) {
                $out['head']['tree_size'] = 1; // a shrunken log
            }

            return $out;
        };
        try {
            $a->lookup("{$bob['username']}@b.test");
            self::fail('A shrunken log was accepted.');
        } catch (FederationException $e) {
            self::assertStringContainsString('not signed by its pinned log key', $e->getMessage());
        }
    }

    /**
     * The log has three entry types. One of any other type is refused, never read as an
     * identity: PHP's loose switch took `"type": true` for `identity` (internal review 2,
     * findings 3 and 4).
     */
    public function testALogEntryOfAnUnknownTypeIsRefused(): void
    {
        $append = new \ReflectionMethod(TransparencyLog::class, 'appendPayload');
        foreach (['x', true, null] as $type) {
            $user = $this->makeUser('typed');
            $entry = ['v' => 1, 'type' => $type, 'user_id' => $user['id'], 'username' => $user['username'], 'box_public' => base64_encode($user['box_public']), 'sign_public' => base64_encode($user['sign_public'])];
            $append->invoke($this->appWithDatabase()->transparency(), $user['id'], $entry);
            try {
                $this->server('a.test')->lookup("{$user['username']}@b.test");
                self::fail('A log entry of type ' . json_encode($type) . ' was accepted.');
            } catch (FederationException $e) {
                self::assertStringContainsString('unknown type', $e->getMessage());
            }
        }
    }

    /**
     * A revoked device, put back in the answer. Returns the tamper hook's view of it.
     *
     * @param callable(list<array<string, mixed>>, string): list<array<string, mixed>> $entries
     */
    private function resurrectRevokedDevice(callable $entries): string
    {
        $bob = $this->makeUser('bob');
        $device = $this->registerMlsDevice($bob, 'phone');
        $this->appWithDatabase()->mls()->revokeDevice($bob['id'], $device['device_id']);
        $deviceId = $device['device_id'];
        $this->tamper = static function (string $path, array $out) use ($entries, $deviceId): array {
            if (str_contains($path, '/api/federation/users/')) {
                foreach ($out['entries'] as $e) {
                    $p = json_decode($e['payload'], true);
                    if (($p['type'] ?? null) === 'device' && $p['device_id'] === $deviceId) {
                        $out['devices'][] = ['device_id' => $deviceId, 'mls_signature_public' => $p['mls_signature_public'], 'label' => 'phone'];
                    }
                }
                $out['entries'] = $entries($out['entries'], $deviceId);
            }

            return $out;
        };

        return "{$bob['username']}@b.test";
    }

    public function testEntriesOutOfOrderAreRefused(): void
    {
        // Revocation first, binding after: replayed in served order the device is live.
        $address = $this->resurrectRevokedDevice(static fn (array $entries): array => array_reverse($entries));
        try {
            $this->server('a.test')->lookup($address);
            self::fail('A reordered answer brought a revoked device back.');
        } catch (FederationException $e) {
            self::assertStringContainsString('order', $e->getMessage());
        }
    }

    public function testAnAnswerLeavingOutARevocationIsRefused(): void
    {
        $address = $this->resurrectRevokedDevice(static fn (array $entries, string $deviceId): array => array_values(array_filter(
            $entries,
            static fn (array $e): bool => !str_contains($e['payload'], '"device-revoked"'),
        )));
        try {
            $this->server('a.test')->lookup($address);
            self::fail('An answer without the revocation brought a revoked device back.');
        } catch (FederationException $e) {
            self::assertStringContainsString('every log entry', $e->getMessage());
        }
    }

    public function testALogPageThatHidesTheRevocationIsRefused(): void
    {
        // The peer also rewrites the log pages it serves, so that its count of entries
        // about the user agrees with the answer: the rebuilt root then differs from the head.
        $address = $this->resurrectRevokedDevice(static fn (array $entries): array => array_values(array_filter(
            $entries,
            static fn (array $e): bool => !str_contains($e['payload'], '"device-revoked"'),
        )));
        $inner = $this->tamper;
        $this->tamper = static function (string $path, array $out) use ($inner): array {
            if ($path === '/api/federation/log') {
                foreach ($out['entries'] as $i => $e) {
                    if (str_contains($e['payload'], '"device-revoked"')) {
                        $out['entries'][$i]['payload'] = str_replace('"device-revoked"', '"device-gone"', $e['payload']);
                    }
                }

                return $out;
            }

            return $inner === null ? $out : $inner($path, $out);
        };
        try {
            $this->server('a.test')->lookup($address);
            self::fail('Rewritten log pages hid a revocation.');
        } catch (FederationException $e) {
            self::assertStringContainsString('do not match its signed tree head', $e->getMessage());
        }
    }

    public function testAnEntryOfUnknownTypeIsNotTakenForAnIdentity(): void
    {
        $bob = $this->makeUser('bob');
        $box = base64_encode(random_bytes(32));
        $sign = base64_encode(random_bytes(32));
        // `"type": true` matched `case 'identity'` in a loose switch.
        $append = new \ReflectionMethod($this->appWithDatabase()->transparency(), 'appendPayload');
        $append->invoke($this->appWithDatabase()->transparency(), $bob['id'], ['type' => true, 'user_id' => $bob['id'], 'username' => $bob['username'], 'box_public' => $box, 'sign_public' => $sign]);
        $this->tamper = static function (string $path, array $out) use ($box, $sign): array {
            if (str_contains($path, '/api/federation/users/')) {
                $out['user']['box_public'] = $box;
                $out['user']['sign_public'] = $sign;
            }

            return $out;
        };
        try {
            $this->server('a.test')->lookup("{$bob['username']}@b.test");
            self::fail('An entry of type true was taken for an identity.');
        } catch (FederationException $e) {
            self::assertStringContainsString('unknown type', $e->getMessage());
        }
    }

    public function testLookupsThatOverlapWhileThePeerLogGrowsBothSucceed(): void
    {
        $bob = $this->makeUser('bob');
        $a = $this->server('a.test');
        $a->lookup("{$bob['username']}@b.test");
        $carol = $this->makeUser('carol');
        // While the lookup of carol reads b.test's log, b.test gains a user and another
        // request on a.test looks that user up from start to finish.
        $nested = null;
        $this->recorder = function (string $url) use (&$nested, $a): void {
            if ($nested === null && str_contains($url, '/api/federation/log')) {
                $nested = 'started';
                $dave = $this->makeUser('dave');
                $nested = $a->lookup("{$dave['username']}@b.test");
            }
        };
        try {
            $found = $a->lookup("{$carol['username']}@b.test");
        } finally {
            $this->recorder = null;
        }
        self::assertSame("{$carol['username']}@b.test", $found['address']);
        self::assertIsArray($nested);
        self::assertStringStartsWith('dave', $nested['address']);
    }

    public function testARecentLookupServesOtherUsersWithoutAskingThePeerAgain(): void
    {
        $bob = $this->makeUser('bob');
        $a = $this->server('a.test');
        $address = "{$bob['username']}@b.test";
        $asked = 0;
        $counted = 0;
        $count = function () use (&$counted): void { $counted++; };
        $this->recorder = function (string $url) use (&$asked): void {
            if (str_contains($url, '/api/federation/users/')) {
                $asked++;
            }
        };
        try {
            $first = $a->recentLookup("{$bob['username']}@B.TEST", true, $count);
            $second = $a->recentLookup(" {$address}", true, $count);
            self::assertSame($first, $second);
            self::assertSame([1, 1], [$asked, $counted], 'the second answer came from the cache and was not counted');

            // Someone who shares no conversation with bob gets no cached answer: its speed
            // would tell them that somebody here looked bob up.
            $a->recentLookup($address, false, $count);
            self::assertSame([2, 2], [$asked, $counted]);

            // lookup() always asks the peer.
            $a->lookup($address);
            self::assertSame(3, $asked);

            // A refused lookup of the host drops what was cached for it.
            $this->tamper = static fn (string $path, array $out): array => str_starts_with($path, '/api/federation/users/') ? ['head' => ['tree_size' => 'x']] + $out : $out;
            try {
                $a->lookup($address);
                self::fail('a malformed answer was accepted');
            } catch (FederationException) {
            }
            $this->tamper = null;
            $a->recentLookup($address, true, $count);
            self::assertSame([5, 3], [$asked, $counted], 'after a refusal the cache is not used');
        } finally {
            $this->recorder = null;
            $this->tamper = null;
        }
    }

    public function testOnlyMembersOfAConversationWithSomeoneShareTheirCachedLookup(): void
    {
        $alice = $this->makeUser('alice');
        $carol = $this->makeUser('carol');
        $repo = $this->appWithDatabase()->conversations();
        $address = self::uniqueName('bob') . '@b.test';
        $id = $repo->createMls('group', 'across', (int) $alice['id'], [(int) $alice['id']], bin2hex(random_bytes(16)));
        [$name] = explode('@', $address);
        $repo->addRemoteMembers($id, [['address' => $address, 'host' => 'b.test', 'username' => $name, 'display_name' => 'Bob', 'box_public' => random_bytes(32), 'sign_public' => random_bytes(32)]], 1, true);

        self::assertTrue($repo->sharesConversationWith((int) $alice['id'], $address));
        self::assertFalse($repo->sharesConversationWith((int) $carol['id'], $address));
        self::assertFalse($repo->sharesConversationWith((int) $alice['id'], 'someone_else@b.test'));
    }

    public function testALongLogIsReadOverSeveralLookups(): void
    {
        $bob = $this->makeUser('bob');
        $app = $this->appWithDatabase();
        // Make sure the log is longer than one page whatever ran before.
        for ($i = $app->transparency()->size(); $i <= Federation::LOG_PAGE; $i++) {
            $app->transparency()->appendDevice($bob['id'], $bob['username'], 'filler' . $i, random_bytes(32));
            $app->transparency()->appendDeviceRevocation($bob['id'], $bob['username'], 'filler' . $i);
        }
        $this->server('b.test');
        $a = new Federation('a.test', $app->transparency(), $app->suitePolicy(), $app->users(), $app->devices(), new Peers($app->pdo()), $this->transport(), $app->redis(), true, 1);
        $this->servers['a.test'] = $a;

        $size = $app->transparency()->size();
        $refusals = 0;
        for ($try = 0; $try < 100; $try++) {
            try {
                $found = $a->lookup("{$bob['username']}@b.test");
                break;
            } catch (FederationException $e) {
                self::assertStringContainsString('Still reading the log', $e->getMessage());
                $refusals++;
            }
        }
        self::assertSame((int) ceil($size / Federation::LOG_PAGE) - 1, $refusals, 'one page per lookup, each proven against the head by consistency');
        self::assertSame($bob['username'] . '@b.test', $found['address'] ?? null);
    }

    public function testIncomingRequestsMustBeSignedByAPinnedServerAndAreGoodOnce(): void
    {
        $a = $this->server('a.test');
        $b = $this->server('b.test');
        $bob = $this->makeUser('bob');
        $path = '/api/federation/users/' . $bob['username'];

        $this->assertHttpError(401, fn () => $b->authenticate(new Request('GET', $path, [], [], ['REQUEST_URI' => $path])), 'no signature');

        $headers = $a->sign('b.test', 'GET', $path . '?since=0');
        $server = ['REQUEST_URI' => $path . '?since=0'];
        foreach ($headers as $k => $v) {
            $server['HTTP_' . strtoupper(str_replace('-', '_', $k))] = $v;
        }
        self::assertSame('a.test', $b->authenticate(new Request('GET', $path, ['since' => '0'], [], $server)));
        $this->assertHttpError(401, fn () => $b->authenticate(new Request('GET', $path, ['since' => '0'], [], $server)), 'replayed');

        $server['HTTP_AMS_SIGNATURE'] = base64_encode(random_bytes(64));
        $this->assertHttpError(401, fn () => $b->authenticate(new Request('GET', $path, ['since' => '0'], [], $server)), 'forged');

        $stale = $a->sign('b.test', 'GET', $path . '?since=0');
        $server2 = ['REQUEST_URI' => $path . '?since=0', 'HTTP_AMS_SERVER' => 'a.test', 'HTTP_AMS_TIMESTAMP' => (string) (time() - 3600), 'HTTP_AMS_NONCE' => $stale['AMS-Nonce'], 'HTTP_AMS_SIGNATURE' => $stale['AMS-Signature']];
        $this->assertHttpError(401, fn () => $b->authenticate(new Request('GET', $path, ['since' => '0'], [], $server2)), 'old timestamp');
    }

    public function testARequestSignedForOneServerIsRefusedByAnother(): void
    {
        $bob = $this->makeUser('bob');
        $a = $this->server('a.test');
        $c = $this->server('c.test');
        $this->appWithDatabase()->pdo()->exec("DELETE FROM federation_peers WHERE host = 'c.test'");
        $seen = [];
        $this->recorder = static function (string $url, array $headers) use (&$seen): void {
            $seen[] = [$url, $headers];
        };
        $a->lookup("{$bob['username']}@b.test");
        $this->recorder = null;

        // a.test's signed request to b.test, replayed by b.test to c.test before the
        // nonce reaches c.test, must not pass as a.test talking to c.test.
        [$url, $headers] = array_values(array_filter($seen, static fn (array $r) => str_contains($r[0], '/api/federation/users/')))[0];
        $parts = parse_url($url);
        $uri = $parts['path'] . '?' . $parts['query'];
        parse_str($parts['query'], $query);
        $server = ['REQUEST_URI' => $uri];
        foreach ($headers as $k => $v) {
            $server['HTTP_' . strtoupper(str_replace('-', '_', $k))] = $v;
        }
        // The servers in this test share one Redis; separate servers do not share nonces.
        $this->appWithDatabase()->redis()->del('ams:rl:fed-first:0.0.0.0', "ams:fed:seen:a.test:{$headers['AMS-Nonce']}");
        try {
            $c->authenticate(new Request('GET', $parts['path'], $query, [], $server));
            self::fail('c.test accepted a request a.test signed for b.test.');
        } catch (HttpError $e) {
            self::assertSame(401, $e->status);
            self::assertStringContainsString('signature does not verify', $e->getMessage());
        }
    }

    public function testAddressesAreParsedStrictly(): void
    {
        self::assertSame(['alice', 'chat.example.org'], Federation::splitAddress(' Alice@Chat.Example.org '));
        self::assertSame(['alice', 'localhost:8080'], Federation::splitAddress('alice@localhost:8080'));
        foreach (['alice', '@x.org', 'al@', 'alice@-bad.org', 'alice@a..b', 'al ice@x.org', 'alice@x.org/path'] as $bad) {
            try {
                Federation::splitAddress($bad);
                self::fail("Accepted {$bad}");
            } catch (FederationException) {
                // expected
            }
        }
    }

    public function testAPeerCannotListUsersAndTheirDeviceLabelsWithoutLimit(): void
    {
        $alice = $this->makeUser('alice');
        $this->registerMlsDevice($alice, 'phone');
        $b = $this->server('b.test');
        $this->appWithDatabase()->redis()->del('ams:rl:fed-user:c.test', 'ams:rl:fed-user:d.test');

        for ($i = 0; $i < Federation::USER_LOOKUPS_PER_PEER; $i++) {
            self::assertSame('phone', $b->describeUser($alice['username'], 0, 'c.test')['devices'][0]['label']);
        }
        $this->assertHttpError(429, fn () => $b->describeUser($alice['username'], 0, 'c.test'), 'the next lookup from the same peer');
        $this->assertHttpError(429, fn () => $b->describeUser('nobody_at_all', 0, 'c.test'), 'misses count too, or names could be probed');
        self::assertSame($alice['username'], $b->describeUser($alice['username'], 0, 'd.test')['user']['username'], 'another peer is not affected');
    }

    /**
     * Every way a peer can tamper with what it serves to a first lookup, and the exact
     * refusal each one meets. Each case runs against a fresh pair, so no pin or scanned
     * stretch of the log is carried over.
     *
     * @return iterable<string, array{string, \Closure(array<string, mixed>): array<string, mixed>, string}>
     */
    public static function tamperedFirstLookups(): iterable
    {
        $users = '/api/federation/users/';
        yield 'document for another host' => ['/.well-known/ams', static fn (array $o): array => ['host' => 'evil.test'] + $o, 'b.test served a malformed server document.'];
        yield 'document not signed by its key' => ['/.well-known/ams', static fn (array $o): array => ['ciphersuites' => []] + $o, 'The server document of b.test is not signed by the key it names.'];
        yield 'log page short of a leaf' => ['/api/federation/log', static fn (array $o): array => ['entries' => array_slice($o['entries'], 1)] + $o, 'b.test served a malformed page of its log.'];
        yield 'log page shifted' => ['/api/federation/log', static function (array $o): array {
            $o['entries'][0]['index']++;

            return $o;
        }, 'b.test served its log out of order.'];
        yield 'answer without a consistency list' => [$users, static function (array $o): array {
            unset($o['consistency']);

            return $o;
        }, 'b.test answered the lookup with a malformed body.'];
        yield 'head with a non-hex root' => [$users, static function (array $o): array {
            $o['head']['root_hash'] = str_repeat('z', 64);

            return $o;
        }, 'b.test served a malformed tree head.'];
        yield 'answer about someone else' => [$users, static function (array $o): array {
            $o['user']['username'] = 'mallory';

            return $o;
        }, 'b.test answered about a different user.'];
        yield 'entry without a proof list' => [$users, static function (array $o): array {
            $o['entries'][0]['proof'] = 'none';

            return $o;
        }, 'b.test served a malformed log entry.'];
        yield 'entry not in the tree' => [$users, static function (array $o): array {
            $o['entries'][0]['payload'] .= ' ';

            return $o;
        }, 'b.test served a log entry that is not in its tree.'];
        yield 'device that is not an object' => [$users, static function (array $o): array {
            $o['devices'][] = 'phone';

            return $o;
        }, 'b.test served a malformed device.'];
    }

    /** @param \Closure(array<string, mixed>): array<string, mixed> $mutate */
    #[DataProvider('tamperedFirstLookups')]
    public function testATamperedFirstLookupIsRefused(string $path, \Closure $mutate, string $message): void
    {
        $bob = $this->makeUser('bob');
        $this->tamper = static fn (string $p, array $out): array => str_contains($p, $path) ? $mutate($out) : $out;

        $this->expectException(FederationException::class);
        $this->expectExceptionMessage($message);
        $this->server('a.test')->lookup("{$bob['username']}@b.test");
    }

    public function testAPinnedPeerThatChangesItsLogKeyIsRefused(): void
    {
        $bob = $this->makeUser('bob');
        $a = $this->server('a.test');
        $a->lookup("{$bob['username']}@b.test");
        $this->appWithDatabase()->redis()->del('ams:fed:doc:b.test');

        // A document that verifies on its own, under a key that is not the pinned one.
        $keys = sodium_crypto_sign_keypair();
        $this->tamper = static function (string $path, array $out) use ($keys): array {
            if ($path !== '/.well-known/ams') {
                return $out;
            }
            unset($out['signature']);
            $out['log_public_key'] = base64_encode(sodium_crypto_sign_publickey($keys));
            ksort($out);
            $signature = sodium_crypto_sign_detached(Federation::DOC_CONTEXT . json_encode($out, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), sodium_crypto_sign_secretkey($keys));

            return $out + ['signature' => base64_encode($signature)];
        };

        $this->expectException(FederationException::class);
        $this->expectExceptionMessage('b.test now presents a different log key than the one pinned here. Refusing until an operator clears the pin.');
        $a->lookup("{$bob['username']}@b.test");
    }

    public function testAHeadThatDoesNotExtendTheLastOneSeenIsRefused(): void
    {
        $bob = $this->makeUser('bob');
        $a = $this->server('a.test');
        $a->lookup("{$bob['username']}@b.test");
        $this->makeUser('carol'); // the log grows, so the next answer must carry a consistency proof

        $this->tamper = static function (string $path, array $out): array {
            if (str_contains($path, '/api/federation/users/')) {
                $out['consistency'] = [str_repeat('ab', 32)];
            }

            return $out;
        };

        $this->expectException(FederationException::class);
        $this->expectExceptionMessage('The log of b.test no longer extends the history it showed before.');
        $a->lookup("{$bob['username']}@b.test");
    }

    /**
     * Rebuild one of the two servers with a log that names these witnesses, keeping the
     * pins the other server holds.
     *
     * @param list<string> $witnessKeys raw Ed25519 public keys
     */
    private function withWitnesses(string $host, array $witnessKeys): void
    {
        $this->server('a.test');
        $this->server('b.test');
        $app = $this->appWithDatabase();
        $log = new TransparencyLog($app->pdo(), $app->vault()->derive('transparency-log-signing-key'), $witnessKeys);
        $this->servers[$host] = new Federation($host, $log, $app->suitePolicy(), $app->users(), $app->devices(), new Peers($app->pdo()), $this->transport(), $app->redis(), true);
        $app->redis()->del("ams:fed:doc:{$host}");
    }

    /** A witness cosigns the log's current head, as bin/ams transparency:witness does. */
    private function cosignHead(string $witness): void
    {
        $app = $this->appWithDatabase();
        $public = sodium_crypto_sign_publickey($witness);
        $log = new TransparencyLog($app->pdo(), $app->vault()->derive('transparency-log-signing-key'), [$public]);
        $head = $log->head();
        $signature = sodium_crypto_sign_detached(Witness::message($head['tree_size'], $head['root_hash']), sodium_crypto_sign_secretkey($witness));
        self::assertTrue($log->cosign($public, $head['tree_size'], $head['root_hash'], $signature));
    }

    public function testAPeerHeadNeedsAMajorityOfItsWitnesses(): void
    {
        [$w1, $w2] = [sodium_crypto_sign_keypair(), sodium_crypto_sign_keypair()];
        $this->withWitnesses('b.test', [sodium_crypto_sign_publickey($w1), sodium_crypto_sign_publickey($w2)]);
        $bob = $this->makeUser('bob');
        $this->cosignHead($w1);
        $a = $this->server('a.test');

        try {
            $a->lookup("{$bob['username']}@b.test");
            self::fail('a head confirmed by one of two witnesses was accepted');
        } catch (FederationException $e) {
            self::assertSame('Only 1 of 2 witnesses of b.test have confirmed its log (need 2).', $e->getMessage());
        }

        // Once the second witness has seen it, the head counts, and so does a later head
        // that extends the witnessed one by a consistency proof.
        $this->cosignHead($w2);
        self::assertSame("{$bob['username']}@b.test", $a->lookup("{$bob['username']}@b.test")['address']);
        $carol = $this->makeUser('carol');
        // A new request on b.test, so its log sees the leaf carol added.
        $this->withWitnesses('b.test', [sodium_crypto_sign_publickey($w1), sodium_crypto_sign_publickey($w2)]);
        self::assertSame("{$carol['username']}@b.test", $a->lookup("{$carol['username']}@b.test")['address']);
        self::assertCount(2, (new Peers($this->appWithDatabase()->pdo()))->find('b.test')['witnesses'] ?? []);
    }

    public function testAPeerHeadThatForksAfterTheWitnessedSizeIsRefused(): void
    {
        $w = sodium_crypto_sign_keypair();
        $this->withWitnesses('b.test', [sodium_crypto_sign_publickey($w)]);
        $bob = $this->makeUser('bob');
        $this->cosignHead($w);
        $this->makeUser('carol'); // the head moves past the witnessed size

        $this->tamper = static function (string $path, array $out): array {
            if (str_contains($path, '/api/federation/users/')) {
                $out['witnesses'][0]['consistency'] = [str_repeat('cd', 32)];
            }

            return $out;
        };

        $this->expectException(FederationException::class);
        $this->expectExceptionMessage('The log of b.test does not extend what one of its witnesses saw: possible split view.');
        $this->server('a.test')->lookup("{$bob['username']}@b.test");
    }

    public function testAForgedWitnessCosignatureIsRefused(): void
    {
        $w = sodium_crypto_sign_keypair();
        $this->withWitnesses('b.test', [sodium_crypto_sign_publickey($w)]);
        $bob = $this->makeUser('bob');
        $this->cosignHead($w);
        $forger = sodium_crypto_sign_keypair();

        $this->tamper = static function (string $path, array $out) use ($forger): array {
            if (str_contains($path, '/api/federation/users/')) {
                $c = $out['witnesses'][0];
                $out['witnesses'][0]['signature'] = base64_encode(sodium_crypto_sign_detached(Witness::message($c['tree_size'], $c['root_hash']), sodium_crypto_sign_secretkey($forger)));
            }

            return $out;
        };

        $this->expectException(FederationException::class);
        $this->expectExceptionMessage('A witness cosignature on the log of b.test does not verify.');
        $this->server('a.test')->lookup("{$bob['username']}@b.test");
    }

    public function testAPeerThatDropsAPinnedWitnessIsRefusedButMayAddOne(): void
    {
        [$w1, $w2] = [sodium_crypto_sign_keypair(), sodium_crypto_sign_keypair()];
        $this->withWitnesses('b.test', [sodium_crypto_sign_publickey($w1)]);
        $bob = $this->makeUser('bob');
        $this->cosignHead($w1);
        $a = $this->server('a.test');
        $a->lookup("{$bob['username']}@b.test");

        // Adding a witness is allowed, and from then on it is part of the quorum.
        $this->withWitnesses('b.test', [sodium_crypto_sign_publickey($w1), sodium_crypto_sign_publickey($w2)]);
        $this->cosignHead($w2);
        $a->lookup("{$bob['username']}@b.test");

        // Dropping the inconvenient one is not.
        $this->withWitnesses('b.test', [sodium_crypto_sign_publickey($w2)]);
        $this->expectException(FederationException::class);
        $this->expectExceptionMessage('b.test no longer lists log witness ' . substr(base64_encode(sodium_crypto_sign_publickey($w1)), 0, 12) . '…, which it listed before. Refusing until an operator clears the pin.');
        $a->lookup("{$bob['username']}@b.test");
    }

    public function testTheServerDocumentListsItsLogWitnesses(): void
    {
        $w = sodium_crypto_sign_keypair();
        $this->withWitnesses('b.test', [sodium_crypto_sign_publickey($w)]);
        self::assertSame([base64_encode(sodium_crypto_sign_publickey($w))], $this->servers['b.test']->document()['witness_keys']);
        self::assertSame([], $this->server('a.test')->document()['witness_keys']);
    }

    public function testWitnessesTheOperatorTrustsAreCountedApartFromThePeersOwn(): void
    {
        // b.test lists three witnesses of its own choosing and a fourth that a.test's
        // operator trusts. The three can confirm a head between them, but a.test still
        // needs the one it trusts.
        $own = [sodium_crypto_sign_keypair(), sodium_crypto_sign_keypair(), sodium_crypto_sign_keypair()];
        $trusted = sodium_crypto_sign_keypair();
        $listed = [...array_map('sodium_crypto_sign_publickey', $own), sodium_crypto_sign_publickey($trusted)];
        $this->trustedByA = ['b.test' => [sodium_crypto_sign_publickey($trusted)]];
        $this->withWitnesses('b.test', $listed);
        $bob = $this->makeUser('bob');
        foreach ($own as $w) {
            $this->cosignHead($w);
        }
        $a = $this->server('a.test');

        try {
            $a->lookup("{$bob['username']}@b.test");
            self::fail('a head without the trusted witness was accepted');
        } catch (FederationException $e) {
            self::assertSame('Only 0 of 1 witnesses of b.test that this server trusts have confirmed its log (need 1).', $e->getMessage());
        }

        $this->cosignHead($trusted);
        self::assertSame("{$bob['username']}@b.test", $a->lookup("{$bob['username']}@b.test")['address']);
    }

    public function testTrustedWitnessesAreParsedStrictly(): void
    {
        $k1 = base64_encode(sodium_crypto_sign_publickey(sodium_crypto_sign_keypair()));
        $k2 = base64_encode(sodium_crypto_sign_publickey(sodium_crypto_sign_keypair()));
        $parsed = Federation::parseTrustedWitnesses(" b.test={$k1},{$k2} ; peer.example:8443={$k2};");
        self::assertSame(['b.test', 'peer.example:8443'], array_keys($parsed));
        self::assertSame([base64_decode($k1), base64_decode($k2)], $parsed['b.test']);
        self::assertSame([], Federation::parseTrustedWitnesses(''));

        foreach (['b.test=', 'b.test=not-a-key', 'b.test'] as $bad) {
            try {
                Federation::parseTrustedWitnesses($bad);
                self::fail("accepted {$bad}");
            } catch (\InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
    }
}
