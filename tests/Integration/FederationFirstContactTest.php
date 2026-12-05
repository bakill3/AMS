<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Integration;

use Deost\Ams\Federation\CurlTransport;
use Deost\Ams\Federation\Federation;
use Deost\Ams\Federation\PeerAddress;
use Deost\Ams\Federation\Peers;
use Deost\Ams\Federation\Transport;
use Deost\Ams\Http\HttpError;
use Deost\Ams\Http\Request;

/**
 * An unsigned request that names a server makes this server fetch that server's
 * document before any signature can be checked. Where it may connect, and how often a
 * stranger can make it try, is bounded.
 */
final class FederationFirstContactTest extends IntegrationTestCase
{
    /** @var list<string> */
    private array $fetched = [];

    protected function setUp(): void
    {
        parent::setUp();
        $redis = $this->appWithDatabase()->redis();
        foreach ((array) $redis->keys('ams:rl:fed-*') as $key) {
            $redis->del((string) $key);
        }
        foreach ((array) $redis->keys('ams:fed:doc:*.first.test') as $key) {
            $redis->del((string) $key);
        }
    }

    private function federation(Transport $transport): Federation
    {
        $app = $this->appWithDatabase();

        return new Federation('home.first.test', $app->transparency(), $app->suitePolicy(), $app->users(), $app->devices(), new Peers($app->pdo()), $transport, $app->redis(), false);
    }

    private function counting(): Transport
    {
        return new class($this->fetched) implements Transport {
            /** @param list<string> $fetched */
            public function __construct(private array &$fetched)
            {
            }

            public function request(string $method, string $url, array $headers = [], string $body = ''): array
            {
                $this->fetched[] = $url;

                return ['status' => 503, 'body' => ''];
            }
        };
    }

    /** An unsigned-looking but well-formed request naming $host, from $ip. */
    private static function request(string $host, string $ip = '203.0.113.7'): Request
    {
        return new Request('GET', '/api/federation/users/someone', [], [], [
            'REQUEST_URI' => '/api/federation/users/someone',
            'REMOTE_ADDR' => $ip,
            'HTTP_AMS_SERVER' => $host,
            'HTTP_AMS_TIMESTAMP' => (string) time(),
            'HTTP_AMS_NONCE' => bin2hex(random_bytes(16)),
            'HTTP_AMS_SIGNATURE' => base64_encode(random_bytes(64)),
        ]);
    }

    private function refusal(Federation $federation, Request $request): HttpError
    {
        try {
            $federation->authenticate($request);
        } catch (HttpError $e) {
            return $e;
        }
        self::fail('The request was accepted.');
    }

    public function testInternalHostsAreRefusedWithoutBeingFetched(): void
    {
        $federation = $this->federation(new CurlTransport(2.0, new PeerAddress(false)));
        foreach (['localhost', 'localhost:8093', '127.0.0.1', '10.0.0.1', '169.254.169.254', '0.0.0.0'] as $host) {
            $e = $this->refusal($federation, self::request($host));
            self::assertSame(401, $e->status, $host);
            self::assertStringContainsString('refuses to contact', $e->getMessage(), $host);
        }
    }

    public function testDocumentFetchesForOneHostAreLimited(): void
    {
        $federation = $this->federation($this->counting());
        for ($i = 0; $i < Federation::DOC_FETCHES_PER_HOST + 5; $i++) {
            // A different address each time: the per-host limit holds regardless of who asks.
            $this->refusal($federation, self::request('down.first.test', "198.51.100.{$i}"));
        }
        self::assertCount(Federation::DOC_FETCHES_PER_HOST, $this->fetched, 'later requests are refused without a fetch');
    }

    public function testFirstContactsFromOneAddressAreLimited(): void
    {
        $federation = $this->federation($this->counting());
        $statuses = [];
        for ($i = 0; $i < Federation::FIRST_CONTACTS_PER_ADDRESS + 3; $i++) {
            $statuses[] = $this->refusal($federation, self::request("h{$i}.first.test"))->status;
        }
        self::assertCount(Federation::FIRST_CONTACTS_PER_ADDRESS, $this->fetched);
        self::assertSame(429, end($statuses));
        // Another address is not affected.
        $this->refusal($federation, self::request('other.first.test', '192.0.2.99'));
        self::assertCount(Federation::FIRST_CONTACTS_PER_ADDRESS + 1, $this->fetched);
    }
}
