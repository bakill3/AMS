<?php

declare(strict_types=1);

namespace Deost\Ams\Controllers;

use Deost\Ams\Http\Auth;
use Deost\Ams\Http\Request;
use Deost\Ams\Http\Response;
use Deost\Ams\Http\Session;
use Deost\Ams\Http\StreamedResponse;
use Deost\Ams\Realtime\EventBus;
use Deost\Ams\Support\Env;

/**
 * Server-Sent Events served by PHP itself, for setups without the async server.
 *
 * In the Docker stack, Caddy routes /api/stream to the async realtime server
 * (bin/ams realtime:serve), which keeps many connections open in one process.
 * This controller speaks the identical protocol for setups without it.
 */
final class StreamController extends Controller
{
    public function stream(Request $request): Response
    {
        $userId = $this->userId();
        $token = (string) Auth::token();
        Session::close();

        $lastEventId = $request->header('Last-Event-ID') ?? $request->query('last_event_id');

        return new StreamedResponse(function () use ($userId, $token, $lastEventId): void {
            @ini_set('zlib.output_compression', '0');
            while (ob_get_level() > 0) {
                ob_end_flush();
            }
            ignore_user_abort(false);
            set_time_limit(0);

            $events = $this->app->events();
            $sessions = $this->app->sessions();
            $presence = $this->app->presence();
            $cursor = $lastEventId !== null && EventBus::isValidId($lastEventId) ? $lastEventId : $events->latestId($userId);

            // An `id:` line without data moves the browser's Last-Event-ID without firing
            // an event, so a reconnect always resumes from here and never skips anything.
            $retryMs = Env::int('STREAM_RETRY_MS', 2000);
            echo "retry: {$retryMs}\nid: {$cursor}\n: connected\n\n";
            flush();

            if ($presence->heartbeat($userId)) {
                $events->publish($this->app->conversations()->peerIds($userId), 'presence', ['user_id' => $userId, 'online' => true]);
            }

            $deadline = microtime(true) + Env::int('STREAM_SECONDS', 25);
            // Each heartbeat (at most 5 s apart) checks the session is still live, as the
            // async server does: one ended elsewhere stops getting events then, not at the
            // end of the connection.
            while (($remaining = $deadline - microtime(true)) > 0 && connection_aborted() === 0 && $sessions->isLive($token, $userId)) {
                foreach ($events->read($userId, $cursor, max(1, min(5000, (int) ($remaining * 1000)))) as $event) {
                    $cursor = $event['id'];
                    echo "id: {$event['id']}\nevent: {$event['type']}\ndata: "
                        . json_encode($event['data'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n\n";
                }

                echo "id: {$cursor}\n: ping\n\n";
                flush();
                $presence->heartbeat($userId);
            }
        }, 200, [
            'Content-Type' => 'text/event-stream; charset=utf-8',
            'Cache-Control' => 'no-cache, no-transform',
            'X-Accel-Buffering' => 'no',
        ]);
    }
}
