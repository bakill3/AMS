<?php

declare(strict_types=1);

namespace Deost\Ams\Controllers;

use Deost\Ams\Http\Auth;
use Deost\Ams\Http\Csrf;
use Deost\Ams\Http\Request;
use Deost\Ams\Http\Response;
use Deost\Ams\Http\View;
use Deost\Ams\Support\Env;

final class ChatController extends Controller
{
    public function home(Request $request): Response
    {
        return Response::redirect(Auth::id() !== null ? '/chat' : '/login');
    }

    public function show(Request $request): Response
    {
        $user = $this->app->users()->findById($this->userId());
        if ($user === null) {
            Auth::logout($this->app->sessions());

            return Response::redirect('/login');
        }

        return View::page('chat', [
            'title' => 'AMS',
            'me' => $user,
            'csrf' => Csrf::token(),
            // MLS groups of conversations on this server are bound to this host.
            'host' => strtolower((string) Env::get('AMS_HOST', '')),
            'streamUrl' => Env::get('REALTIME_PUBLIC_URL', '/api/stream'),
            'bodyClass' => 'page-chat',
            'scripts' => ['vendor/libsodium.js', 'vendor/libsodium-wrappers.js'],
            'modules' => ['app.js'],
        ]);
    }
}
