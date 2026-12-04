<?php

declare(strict_types=1);

namespace Deost\Ams\Controllers;

use Deost\Ams\Http\Request;
use Deost\Ams\Http\Response;

/** Settings sealed in the browser and kept for the account across its devices. */
final class AccountController extends Controller
{
    /** @param array<string, string> $params */
    public function showBlob(Request $request, array $params): Response
    {
        return Response::json($this->app->sealedBlobs()->get($this->userId(), $params['name'] ?? ''));
    }

    /** @param array<string, string> $params */
    public function putBlob(Request $request, array $params): Response
    {
        $version = $request->input('version');

        return Response::json($this->app->sealedBlobs()->put($this->userId(), $params['name'] ?? '', is_int($version) ? $version : -1, $request->string('blob')));
    }
}
