<?php

declare(strict_types=1);

namespace Deost\Ams\Controllers;

use Deost\Ams\Http\Request;
use Deost\Ams\Http\Response;

final class CommunityController extends Controller
{
    public function index(Request $request): Response
    {
        return Response::json(['communities' => $this->app->communities()->listFor($this->userId())]);
    }

    public function create(Request $request): Response
    {
        return Response::json(['community' => $this->app->communities()->create($this->userId(), $request->string('title'))], 201);
    }

    /** @param array<string, string> $params */
    public function show(Request $request, array $params): Response
    {
        return Response::json(['community' => $this->app->communities()->get($this->userId(), $this->intParam($params, 'id'))]);
    }

    /** @param array<string, string> $params */
    public function addMembers(Request $request, array $params): Response
    {
        $usernames = $request->input('usernames');
        $usernames = is_array($usernames) ? array_values(array_filter($usernames, 'is_string')) : [];

        return Response::json(['community' => $this->app->communities()->addMembers($this->userId(), $this->intParam($params, 'id'), $usernames)]);
    }

    /** @param array<string, string> $params */
    public function setRole(Request $request, array $params): Response
    {
        return Response::json(['community' => $this->app->communities()->setRole($this->userId(), $this->intParam($params, 'id'), $request->string('username'), $request->string('role'))]);
    }

    /** @param array<string, string> $params */
    public function removeMember(Request $request, array $params): Response
    {
        $this->app->communities()->removeMember($this->userId(), $this->intParam($params, 'id'), $request->string('username'));

        return Response::json(['ok' => true]);
    }
}
