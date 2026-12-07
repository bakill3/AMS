<?php

declare(strict_types=1);

namespace Deost\Ams\Controllers;

use Deost\Ams\Auth\AccountService;
use Deost\Ams\Http\Auth;
use Deost\Ams\Http\Csrf;
use Deost\Ams\Http\HttpError;
use Deost\Ams\Http\Request;
use Deost\Ams\Http\Response;
use Deost\Ams\Http\View;
use Deost\Ams\Support\Env;

/**
 * Sign-up and sign-in. The browser does the cryptography (see public/assets/auth.js):
 * these endpoints only ever see a derived auth key, public keys and encrypted blobs.
 */
final class AuthController extends Controller
{
    public function showLogin(Request $request): Response
    {
        return Auth::id() !== null ? Response::redirect('/chat') : $this->page('login');
    }

    public function showRegister(Request $request): Response
    {
        return Auth::id() !== null ? Response::redirect('/chat') : $this->page('register');
    }

    public function showRecover(Request $request): Response
    {
        return Auth::id() !== null ? Response::redirect('/chat') : $this->page('recover');
    }

    /** Prove the recovery code; get the identity wrapped under the recovery key. */
    public function recoverStart(Request $request): Response
    {
        $this->throttle('recover:' . $request->rateKey(), 10, 300, 'Too many attempts. Take a breath and try again in a few minutes.');
        $wrapped = $this->app->accounts()->startRecovery($request->string('username'), $request->string('recovery_auth'));
        if ($wrapped === null) {
            throw new HttpError(422, "That username and recovery code don't match.");
        }

        return Response::json(['wrapped_identity' => $wrapped]);
    }

    /** Replace the password-derived credentials and sign in. */
    public function recoverFinish(Request $request): Response
    {
        $this->throttle('recover:' . $request->rateKey(), 10, 300, 'Too many attempts. Take a breath and try again in a few minutes.');
        $user = $this->app->accounts()->finishRecovery($request->string('username'), $request->string('recovery_auth'), $request->all());
        if ($user === null) {
            throw new HttpError(422, "That username and recovery code don't match.");
        }
        // Recovery replaces the password: every session opened with the old one ends,
        // including any a thief holds.
        $this->app->sessions()->endAll($user['id']);
        Auth::login($this->app->sessions(), $user['id']);

        return Response::json(['user' => $user, 'csrf' => Csrf::token()]);
    }

    public function params(Request $request): Response
    {
        $this->throttle('params:' . $request->rateKey(), 60, 300);

        return Response::json($this->app->accounts()->kdfParams((string) $request->query('username', '')));
    }

    public function login(Request $request): Response
    {
        // A name registration could not have created gets the wrong-password answer
        // before it is looked up or counted.
        $username = AccountService::validUsername($request->string('username'))
            ?? throw new HttpError(422, "That username and password don't match.");
        $throttle = $this->app->loginThrottle();
        $throttle->check($username, $request->rateKey());

        $user = $this->app->accounts()->login($username, $request->string('auth_key'));
        if ($user === null) {
            $throttle->failed($username, $request->rateKey());
            throw new HttpError(422, "That username and password don't match.");
        }
        $throttle->succeeded($username, $request->rateKey());

        Auth::login($this->app->sessions(), $user['id']);

        return Response::json(['user' => $user, 'vault' => $this->app->accounts()->vaultFor($user['id']), 'csrf' => Csrf::token()]);
    }

    public function register(Request $request): Response
    {
        $this->throttle('register:' . $request->rateKey(), 20, 3600, 'Too many new accounts from your network. Try again later.');

        $user = $this->app->accounts()->register($request->all());
        Auth::login($this->app->sessions(), $user['id']);

        return Response::json(['user' => $user, 'csrf' => Csrf::token()], 201);
    }

    public function logout(Request $request): Response
    {
        Auth::logout($this->app->sessions());

        return Response::redirect('/login?signed_out=1');
    }

    public function passkeyLoginOptions(Request $request): Response
    {
        $this->throttle('passkey:' . $request->rateKey(), 30, 300);

        return Response::json(['options' => $this->app->passkeys($request->host())->loginOptions()]);
    }

    public function passkeyLogin(Request $request): Response
    {
        $this->throttle('passkey-login:' . $request->rateKey(), 20, 300);

        $result = $this->app->passkeys($request->host())->login($request->all());
        Auth::login($this->app->sessions(), $result['user']['id']);

        return Response::json([
            'user' => $result['user'],
            'vault' => $this->app->accounts()->vaultFor($result['user']['id']),
            'wrapped_identity' => $result['wrapped_identity'],
            'csrf' => Csrf::token(),
        ]);
    }

    /**
     * Prove the password (its derived auth key, as at sign-in) or a passkey again on this
     * session, which unlocks account changes for the next few minutes. Wrong passwords
     * count toward the same limits as sign-in.
     */
    public function reauth(Request $request): Response
    {
        $userId = $this->userId();
        $user = $this->app->users()->findById($userId) ?? throw new HttpError(401, 'You are not signed in.');
        $token = Auth::token() ?? throw new HttpError(401, 'You are not signed in.');

        if ($request->input('credential_id') !== null) {
            $this->throttle('passkey-login:' . $request->rateKey(), 20, 300);
            $result = $this->app->passkeys($request->host())->login($request->all());
            if ($result['user']['id'] !== $userId) {
                throw new HttpError(422, 'That passkey belongs to another account.');
            }
        } else {
            $throttle = $this->app->loginThrottle();
            $throttle->check($user['username'], $request->rateKey());
            if ($this->app->accounts()->login($user['username'], $request->string('auth_key')) === null) {
                $throttle->failed($user['username'], $request->rateKey());
                throw new HttpError(422, "That password doesn't match.");
            }
            $throttle->succeeded($user['username'], $request->rateKey());
        }

        $this->app->sessions()->authenticated($token);

        return Response::json(['ok' => true]);
    }

    private function throttle(string $key, int $max, int $window, string $message = 'Too many requests. Please slow down.'): void
    {
        if (!$this->app->rateLimiter()->attempt($key, $max, $window)) {
            throw new HttpError(429, $message);
        }
    }

    private function page(string $mode): Response
    {
        return View::page('auth', [
            'title' => ['login' => 'Sign in', 'register' => 'Create account', 'recover' => 'Recover your account'][$mode] . ' · AMS',
            'mode' => $mode,
            'demo' => Env::bool('SEED_DEMO'),
            'csrf' => Csrf::token(),
            'bodyClass' => 'page-auth',
            'scripts' => ['vendor/libsodium.js', 'vendor/libsodium-wrappers.js'],
            'modules' => ['auth.js'],
        ]);
    }
}
