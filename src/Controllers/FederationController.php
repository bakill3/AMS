<?php

declare(strict_types=1);

namespace Deost\Ams\Controllers;

use Deost\Ams\Http\HttpError;
use Deost\Ams\Http\Request;
use Deost\Ams\Http\Response;

/**
 * Endpoints other AMS servers call. Every request is signed by the calling server's
 * log key and checked by Federation::authenticate before anything else happens.
 */
final class FederationController extends Controller
{
    /** Claim key packages for local users on behalf of a remote member. */
    public function keyPackages(Request $request): Response
    {
        $host = $this->app->federation()->authenticate($request);
        $usernames = $request->input('usernames');
        if (!is_array($usernames) || $usernames === [] || count($usernames) > 50) {
            throw new HttpError(422, 'Expected up to 50 usernames.');
        }

        return Response::json($this->app->federatedConversations()->receiveKeyPackageClaim($host, array_values(array_filter($usernames, 'is_string'))));
    }

    /** The origin of a conversation announces it to this server. */
    public function announce(Request $request): Response
    {
        $host = $this->app->federation()->authenticate($request);

        return Response::json($this->app->federatedConversations()->receiveConversation($host, self::body($request)));
    }

    /**
     * The origin delivers an event to this mirror.
     *
     * @param array<string, string> $params
     */
    public function event(Request $request, array $params): Response
    {
        $host = $this->app->federation()->authenticate($request);

        return Response::json($this->app->federatedConversations()->receiveEvent($host, $this->intParam($params, 'id'), self::body($request)));
    }

    /**
     * A mirror forwards a member's action to this origin.
     *
     * @param array<string, string> $params
     */
    public function forward(Request $request, array $params): Response
    {
        $host = $this->app->federation()->authenticate($request);

        return Response::json($this->app->federatedConversations()->receiveForward($host, $this->intParam($params, 'id'), self::body($request)));
    }

    /** @return array<string, mixed> */
    private static function body(Request $request): array
    {
        $data = json_decode($request->body(), true);
        if (!is_array($data)) {
            throw new HttpError(422, 'Expected a JSON object.');
        }

        return $data;
    }
}
