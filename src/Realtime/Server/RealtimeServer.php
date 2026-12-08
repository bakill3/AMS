<?php

declare(strict_types=1);

namespace Deost\Ams\Realtime\Server;

use Clue\React\Redis\Client as RedisClient;
use Clue\React\Redis\Factory as RedisFactory;
use Deost\Ams\Auth\SessionRegistry;
use Deost\Ams\Realtime\EventBus;
use Psr\Http\Message\ServerRequestInterface;
use React\EventLoop\Loop;
use React\Http\HttpServer;
use React\Http\Message\Response;
use React\Promise\PromiseInterface;
use React\Socket\SocketServer;
use React\Stream\ThroughStream;

use function React\Promise\reject;
use function React\Promise\resolve;

/**
 * The async realtime server: one PHP process serving many Server-Sent Event streams.
 *
 *   browser ──GET /api/stream──▶ Caddy ──▶ this server
 *                                           │  authenticates via the PHP session in Redis
 *                                           │  replays missed events from the user's Redis Stream
 *                                           ▼
 *            PSUBSCRIBE ams:live:*  ◀── EventBus::publish() in the web app
 *
 * A single Redis subscription fans out to every local connection, so the cost of an
 * idle connection is a few kilobytes of memory instead of a whole PHP worker. Run more
 * instances behind the proxy to scale horizontally.
 */
final class RealtimeServer
{
    /** @var array<int, array<int, Connection>> user id => connection id => connection */
    private array $connections = [];
    private int $nextId = 1;
    private RedisFactory $factory;
    private ?RedisClient $commands = null;
    /** @var PromiseInterface<RedisClient>|null */
    private ?PromiseInterface $connecting = null;

    public function __construct(
        private readonly string $redisUri,
        private readonly string $listen,
        private readonly int $retryMs = 2000,
        private readonly int $heartbeatSeconds = 15,
        private readonly ?string $allowOrigin = null,
        private readonly bool $debug = false,
    ) {
    }

    public function run(): void
    {
        $this->factory = new RedisFactory();
        $this->subscribe();

        $http = new HttpServer(fn (ServerRequestInterface $request) => $this->handle($request));
        $http->on('error', fn (\Throwable $e) => $this->log('http error: ' . $e->getMessage()));
        $http->listen(new SocketServer($this->listen));

        Loop::addPeriodicTimer(60, fn () => $this->log(sprintf('%d connections, %.1f MB', $this->count(), memory_get_usage(true) / 1048576), true));
        $this->log("listening on {$this->listen}", true);
        Loop::run();
    }

    public function count(): int
    {
        return array_sum(array_map('count', $this->connections));
    }

    /** One dedicated subscriber connection; reconnects and re-subscribes if Redis goes away. */
    private function subscribe(): void
    {
        $this->factory->createClient($this->redisUri)->then(function (RedisClient $redis): void {
            $redis->on('pmessage', function (string $pattern, string $channel, string $payload): void {
                $this->dispatch((int) substr($channel, strlen(EventBus::LIVE_PREFIX)), $payload);
            });
            $redis->on('close', function (): void {
                $this->log('subscriber connection lost; reconnecting', true);
                Loop::addTimer(1, fn () => $this->subscribe());
            });
            $redis->__call('psubscribe', [EventBus::LIVE_PREFIX . '*']);
            $this->log('subscribed to ' . EventBus::LIVE_PREFIX . '*', true);
        }, function (\Throwable $e): void {
            $this->log('cannot reach Redis (' . $e->getMessage() . '); retrying', true);
            Loop::addTimer(2, fn () => $this->subscribe());
        });
    }

    /**
     * The shared command connection, (re)connected on demand.
     *
     * @return PromiseInterface<RedisClient>
     */
    private function redis(): PromiseInterface
    {
        if ($this->commands !== null) {
            return resolve($this->commands);
        }

        return $this->connecting ??= $this->factory->createClient($this->redisUri)->then(function (RedisClient $redis) {
            $redis->on('close', function () {
                $this->commands = null;
            });
            $this->connecting = null;

            return $this->commands = $redis;
        }, function (\Throwable $e) {
            $this->connecting = null;

            return reject($e);
        });
    }

    /**
     * @param list<string> $args
     * @return PromiseInterface<mixed>
     */
    private function command(string $name, array $args): PromiseInterface
    {
        return $this->redis()->then(static fn (RedisClient $redis) => $redis->{$name}(...$args));
    }

    /** @return PromiseInterface<Response>|Response */
    private function handle(ServerRequestInterface $request): PromiseInterface|Response
    {
        $path = $request->getUri()->getPath();

        if ($path === '/health') {
            return Response::json(['status' => 'ok', 'connections' => $this->count()]);
        }
        if ($request->getMethod() === 'OPTIONS' && $this->allowOrigin !== null) {
            return new Response(204, $this->corsHeaders());
        }
        if ($path !== '/api/stream' || $request->getMethod() !== 'GET') {
            return Response::json(['error' => 'Not found.'])->withStatus(404);
        }

        $sessionId = $request->getCookieParams()['ams_session'] ?? '';
        if (!is_string($sessionId) || preg_match('/^[A-Za-z0-9,-]{20,128}$/', $sessionId) !== 1) {
            return self::signedOut();
        }

        $lastEventId = $request->getHeaderLine('Last-Event-ID') ?: ($request->getQueryParams()['last_event_id'] ?? '');
        $resume = is_string($lastEventId) && EventBus::isValidId($lastEventId) ? $lastEventId : null;

        return $this->signedInUser($sessionId)
            ->then(fn (?array $who) => $who === null ? self::signedOut() : $this->open($who['uid'], $who['sid'], $resume))
            ->then(null, fn (\Throwable $e) => Response::json(['error' => 'Realtime is temporarily unavailable.'])->withStatus(503));
    }

    /**
     * The user behind a PHP session id, or null when the session is gone. The PHP session
     * must still have a live record in the session registry (see SessionRegistry):
     * revocation, recovery and sign-out end that record.
     *
     * @return PromiseInterface<array{uid: int, sid: string}|null>
     */
    private function signedInUser(string $sessionId): PromiseInterface
    {
        return $this->command('get', ['ams:sess:' . $sessionId])->then(function ($raw) {
            $session = is_string($raw) ? @unserialize($raw, ['allowed_classes' => false]) : null;
            if (!is_array($session) || !is_int($session['uid'] ?? null) || !is_string($session['sid'] ?? null)) {
                return null;
            }
            $who = ['uid' => $session['uid'], 'sid' => $session['sid']];

            return $this->command('hget', [SessionRegistry::KEY . $who['sid'], 'uid'])
                ->then(static fn ($uid) => $uid === (string) $who['uid'] ? $who : null);
        });
    }

    private static function signedOut(): Response
    {
        return Response::json(['error' => 'You are not signed in.'])->withStatus(401);
    }

    private function open(int $userId, string $token, ?string $lastEventId): Response
    {
        $stream = new ThroughStream();
        $id = $this->nextId++;
        $connection = new Connection($userId, $stream);
        $this->connections[$userId][$id] = $connection;
        $this->log("open #{$id} user {$userId}" . ($lastEventId !== null ? " resume {$lastEventId}" : ''));

        $connection->write("retry: {$this->retryMs}\n: connected\n\n");
        $this->heartbeat($userId);

        // Deliver buffered output as soon as the HTTP server starts reading the body.
        // Cancelling a ReactPHP timer twice is a no-op, so no bookkeeping is needed.
        $flusher = Loop::addPeriodicTimer(0.02, static function ($timer) use ($connection) {
            if ($connection->flush() || !$connection->stream->isWritable()) {
                Loop::cancelTimer($timer);
            }
        });

        $start = $lastEventId !== null
            ? $this->replay($connection, $lastEventId)
            : $this->command('xrevrange', [EventBus::STREAM_PREFIX . $userId, '+', '-', 'COUNT', '1'])->then(function ($entries) use ($connection) {
                $connection->cursor = is_array($entries) && isset($entries[0][0]) ? (string) $entries[0][0] : '0-0';
                $connection->write("id: {$connection->cursor}\n\n");
            });

        $start->then(function () use ($connection, $id) {
            $connection->finishReplay();
            $this->log("live #{$id} from {$connection->cursor}");
        }, function (\Throwable $e) use ($connection) {
            $this->log('replay failed: ' . $e->getMessage(), true);
            $connection->finishReplay();
        });

        $timer = Loop::addPeriodicTimer($this->heartbeatSeconds, function () use ($connection, $userId, $token) {
            $connection->write("id: {$connection->cursor}\n: ping\n\n");
            $this->heartbeat($userId);
            // A session ended elsewhere stops receiving events within one heartbeat.
            $this->command('exists', [SessionRegistry::KEY . $token])->then(function ($exists) use ($connection) {
                if ((int) $exists === 0) {
                    $connection->stream->end();
                }
            }, fn () => null);
        });

        $stream->on('close', function () use ($userId, $id, $timer, $flusher) {
            Loop::cancelTimer($timer);
            Loop::cancelTimer($flusher);
            unset($this->connections[$userId][$id]);
            if (($this->connections[$userId] ?? []) === []) {
                unset($this->connections[$userId]);
            }
            $this->log("close #{$id}");
        });

        return new Response(200, [
            'Content-Type' => 'text/event-stream; charset=utf-8',
            'Cache-Control' => 'no-cache, no-transform',
            'X-Accel-Buffering' => 'no',
        ] + $this->corsHeaders(), $stream);
    }

    /**
     * Send everything after $lastEventId from the durable stream, then go live.
     *
     * @return PromiseInterface<mixed>
     */
    private function replay(Connection $connection, string $lastEventId): PromiseInterface
    {
        $connection->cursor = $lastEventId;

        return $this->command('xrange', [EventBus::STREAM_PREFIX . $connection->userId, $lastEventId, '+', 'COUNT', '1000'])
            ->then(function ($entries) use ($connection) {
                foreach (is_array($entries) ? $entries : [] as $entry) {
                    [$id, $fields] = $entry;
                    $map = [];
                    for ($i = 0; $i + 1 < count($fields); $i += 2) {
                        $map[$fields[$i]] = $fields[$i + 1];
                    }
                    $data = json_decode($map['data'] ?? '{}', true);
                    $connection->send((string) $id, (string) ($map['type'] ?? 'unknown'), is_array($data) ? $data : []);
                }
            });
    }

    private function dispatch(int $userId, string $payload): void
    {
        $event = json_decode($payload, true);
        if (!is_array($event) || !EventBus::isValidId($event['id'] ?? null)) {
            return;
        }

        $targets = $this->connections[$userId] ?? [];
        $this->log(sprintf('event %s %s -> user %d (%d connections)', $event['id'], $event['type'] ?? '?', $userId, count($targets)));
        foreach ($targets as $connection) {
            $connection->live((string) $event['id'], (string) ($event['type'] ?? 'unknown'), is_array($event['data'] ?? null) ? $event['data'] : []);
        }
    }

    private function heartbeat(int $userId): void
    {
        $this->command('set', ['ams:presence:' . $userId, (string) time(), 'EX', '45'])->then(null, fn () => null);
    }

    private function log(string $message, bool $always = false): void
    {
        if ($always || $this->debug) {
            fwrite(STDOUT, '[realtime] ' . gmdate('H:i:s') . ' ' . $message . PHP_EOL);
        }
    }

    /** @return array<string, string> */
    private function corsHeaders(): array
    {
        return $this->allowOrigin === null ? [] : [
            'Access-Control-Allow-Origin' => $this->allowOrigin,
            'Access-Control-Allow-Credentials' => 'true',
            'Access-Control-Allow-Headers' => 'Last-Event-ID',
            'Vary' => 'Origin',
        ];
    }
}
