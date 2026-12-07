<?php

declare(strict_types=1);

namespace Deost\Ams\Http;

use Deost\Ams\App;
use Deost\Ams\Controllers\AccountController;
use Deost\Ams\Controllers\ApiController;
use Deost\Ams\Controllers\CommunityController;
use Deost\Ams\Controllers\AuthController;
use Deost\Ams\Controllers\ChatController;
use Deost\Ams\Controllers\FederationController;
use Deost\Ams\Controllers\HealthController;
use Deost\Ams\Controllers\MlsController;
use Deost\Ams\Controllers\PublicController;
use Deost\Ams\Controllers\StreamController;
use Deost\Ams\Support\Env;

final class Kernel
{
    public function __construct(private readonly App $app, private readonly Router $router)
    {
    }

    public static function routes(): Router
    {
        $auth = ['auth' => true];
        $public = ['session' => false];

        return (new Router())
            ->get('/health', [HealthController::class, 'show'], $public)
            ->get('/.well-known/ams', [PublicController::class, 'serverDocument'], $public)
            ->get('/api/federation/users/{username}', [PublicController::class, 'federatedUser'], $public)
            ->get('/api/federation/log', [PublicController::class, 'federatedLog'], $public)
            ->post('/api/federation/key-packages', [FederationController::class, 'keyPackages'], $public)
            ->post('/api/federation/conversations', [FederationController::class, 'announce'], $public)
            ->post('/api/federation/conversations/{id}/events', [FederationController::class, 'event'], $public)
            ->post('/api/federation/conversations/{id}/messages', [FederationController::class, 'forward'], $public)
            ->get('/api/federation/lookup', [ApiController::class, 'remoteUser'], $auth)

            // Pages
            ->get('/', [ChatController::class, 'home'])
            ->get('/login', [AuthController::class, 'showLogin'])
            ->get('/register', [AuthController::class, 'showRegister'])
            ->get('/recover', [AuthController::class, 'showRecover'])
            ->get('/chat', [ChatController::class, 'show'], $auth)
            ->get('/ledger', [PublicController::class, 'ledgerPage'], $public)
            ->get('/transparency', [PublicController::class, 'transparencyPage'], $public)

            // Accounts (zero-knowledge: the browser sends a derived auth key, never the password)
            ->get('/api/auth/params', [AuthController::class, 'params'])
            ->post('/login', [AuthController::class, 'login'])
            ->post('/register', [AuthController::class, 'register'])
            ->post('/recover/start', [AuthController::class, 'recoverStart'])
            ->post('/recover/finish', [AuthController::class, 'recoverFinish'])
            ->post('/logout', [AuthController::class, 'logout'])
            ->post('/passkeys/login/options', [AuthController::class, 'passkeyLoginOptions'])
            ->post('/passkeys/login', [AuthController::class, 'passkeyLogin'])

            // Public, verifiable data
            ->get('/api/ledger', [PublicController::class, 'ledger'], $public)
            ->get('/api/ledger/{serial}', [PublicController::class, 'batch'], $public)
            ->get('/api/transparency/head', [PublicController::class, 'transparencyHead'], $public)
            ->get('/api/transparency/entries', [PublicController::class, 'transparencyEntries'], $public)
            ->post('/api/transparency/cosign', [PublicController::class, 'transparencyCosign'], $public)

            // App
            ->get('/api/me', [ApiController::class, 'me'], $auth)
            ->post('/api/reauth', [AuthController::class, 'reauth'], $auth)
            ->get('/api/account/recovery', [ApiController::class, 'recoveryStatus'], $auth)
            ->post('/api/account/recovery', [ApiController::class, 'recoverySetup'], $auth)
            ->post('/api/account/recovery/delete', [ApiController::class, 'recoveryRemove'], $auth)
            ->get('/api/users/discover', [ApiController::class, 'discover'], $auth)
            ->get('/api/presence', [ApiController::class, 'presence'], $auth)
            ->get('/api/entropy', [ApiController::class, 'entropy'], $auth)
            ->post('/api/entropy/draw', [ApiController::class, 'draw'], $auth)
            ->get('/api/transparency/audit', [ApiController::class, 'transparencyAudit'], $auth)
            ->get('/api/transparency/leaves', [ApiController::class, 'transparencyLeaves'], $auth)
            ->get('/api/conversations', [ApiController::class, 'conversations'], $auth)
            ->post('/api/conversations', [ApiController::class, 'createConversation'], $auth)
            ->get('/api/conversations/{id}', [ApiController::class, 'conversation'], $auth)
            ->post('/api/conversations/{id}/epochs', [ApiController::class, 'rotate'], $auth)
            ->post('/api/conversations/{id}/leave', [ApiController::class, 'leave'], $auth)
            ->get('/api/conversations/{id}/messages', [ApiController::class, 'messages'], $auth)
            ->post('/api/conversations/{id}/messages', [ApiController::class, 'send'], $auth)
            ->post('/api/conversations/{id}/read', [ApiController::class, 'read'], $auth)
            ->post('/api/conversations/{id}/typing', [ApiController::class, 'typing'], $auth)
            ->get('/api/calls/ice-servers', [ApiController::class, 'iceServers'], $auth)
            ->get('/api/account/blobs/{name}', [AccountController::class, 'showBlob'], $auth)
            ->post('/api/account/blobs/{name}', [AccountController::class, 'putBlob'], $auth)
            ->get('/api/communities', [CommunityController::class, 'index'], $auth)
            ->post('/api/communities', [CommunityController::class, 'create'], $auth)
            ->get('/api/communities/{id}', [CommunityController::class, 'show'], $auth)
            ->post('/api/communities/{id}/members', [CommunityController::class, 'addMembers'], $auth)
            ->post('/api/communities/{id}/roles', [CommunityController::class, 'setRole'], $auth)
            ->post('/api/communities/{id}/remove', [CommunityController::class, 'removeMember'], $auth)
            ->post('/api/conversations/{id}/attachments/{attachment}', [ApiController::class, 'upload'], $auth)
            ->get('/api/attachments/{attachment}', [ApiController::class, 'download'], $auth)
            ->post('/api/conversations/{id}/uploads', [ApiController::class, 'startUpload'], $auth)
            ->get('/api/uploads/{attachment}', [ApiController::class, 'uploadStatus'], $auth)
            ->post('/api/uploads/{attachment}/chunks/{index}', [ApiController::class, 'uploadChunk'], $auth)
            ->post('/api/uploads/{attachment}/complete', [ApiController::class, 'completeUpload'], $auth)
            ->get('/api/attachments/{attachment}/chunks/{index}', [ApiController::class, 'downloadChunk'], $auth)
            ->get('/api/passkeys', [ApiController::class, 'passkeys'], $auth)
            ->post('/api/passkeys/options', [ApiController::class, 'passkeyOptions'], $auth)
            ->post('/api/passkeys', [ApiController::class, 'addPasskey'], $auth)
            ->post('/api/passkeys/{id}/delete', [ApiController::class, 'deletePasskey'], $auth)

            // MLS delivery service: devices, key packages, welcomes, ordered commits
            ->get('/api/devices', [MlsController::class, 'devices'], $auth)
            ->post('/api/devices', [MlsController::class, 'registerDevice'], $auth)
            ->post('/api/devices/{device}/revoke', [MlsController::class, 'revokeDevice'], $auth)
            ->post('/api/devices/{device}/key-packages', [MlsController::class, 'publishKeyPackages'], $auth)
            ->get('/api/devices/{device}/welcomes', [MlsController::class, 'welcomes'], $auth)
            ->post('/api/devices/{device}/welcomes/{id}/ack', [MlsController::class, 'ackWelcome'], $auth)
            ->post('/api/devices/{device}/sync', [MlsController::class, 'pushSync'], $auth)
            ->post('/api/devices/{device}/sync/take', [MlsController::class, 'pullSync'], $auth)
            ->post('/api/mls/key-packages/claim', [MlsController::class, 'claimKeyPackages'], $auth)
            ->post('/api/mls/conversations', [MlsController::class, 'create'], $auth)
            ->post('/api/mls/conversations/{id}/commits', [MlsController::class, 'commit'], $auth)
            ->post('/api/mls/conversations/{id}/migrate', [MlsController::class, 'migrate'], $auth)
            ->get('/api/mls/policy', [MlsController::class, 'policy'], $public)
            ->post('/api/mls/conversations/{id}/messages', [MlsController::class, 'send'], $auth)
            ->post('/api/mls/conversations/{id}/delivery-key', [MlsController::class, 'deliveryKey'], $auth)
            // No session, no cookie: the server learns the group, not the member.
            ->post('/api/mls/conversations/{id}/sealed', [MlsController::class, 'sendSealed'], $public)
            ->get('/api/relay/key', [MlsController::class, 'relayKey'], $public)
            ->post('/api/relay/inbox', [MlsController::class, 'relayInbox'], $public)
            ->get('/api/stream', [StreamController::class, 'stream'], $auth);
    }

    public function handle(Request $request): Response
    {
        try {
            $response = $this->dispatch($request);
        } catch (HttpError $e) {
            $response = $this->error($request, $e->status, $e->getMessage(), $e->reauth);
        } catch (\Throwable $e) {
            error_log('[ams] ' . $e);
            $response = $this->error($request, 500, 'Something went wrong on our side. Please try again.');
        }

        foreach (self::securityHeaders() as $name => $value) {
            $response->headers[$name] ??= $value;
        }
        if (($onion = self::onionLocation($request)) !== null) {
            $response->headers['Onion-Location'] ??= $onion;
        }

        return $response;
    }

    /**
     * The same page on the deployment's onion address, for the Onion-Location header
     * (Tor Browser offers to switch). Null when no address is configured or the visitor
     * is already on it.
     */
    public static function onionLocation(Request $request, ?string $onion = null): ?string
    {
        $onion = strtolower(trim($onion ?? Env::get('ONION_ADDRESS') ?? ''));
        if ($onion === '' || !str_ends_with($onion, '.onion') || str_ends_with($request->host(), '.onion')) {
            return null;
        }

        return 'http://' . $onion . $request->path;
    }

    /** @return array<string, string> */
    public static function securityHeaders(): array
    {
        $connect = "'self'";
        if (($realtime = Env::get('REALTIME_PUBLIC_URL')) !== null) {
            $connect .= ' ' . preg_replace('#^(https?://[^/]+).*$#', '$1', $realtime);
        }
        // Browsers may only talk to relays the operator lists; the page cannot be pointed elsewhere.
        foreach (App::relayUrls() as $relay) {
            $connect .= ' ' . $relay;
        }
        $importMap = 'sha256-' . base64_encode(hash('sha256', import_map(), true));

        return [
            // 'wasm-unsafe-eval' lets libsodium.js and the core run WebAssembly. The only inline
            // script allowed is the import map, by its hash.
            'Content-Security-Policy' => "default-src 'self'; script-src 'self' 'wasm-unsafe-eval' '{$importMap}'; style-src 'self'; "
                . "img-src 'self' data: blob:; media-src 'self' blob:; connect-src {$connect}; font-src 'self'; "
                . "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
            'X-Content-Type-Options' => 'nosniff',
            'X-Frame-Options' => 'DENY',
            'Referrer-Policy' => 'no-referrer',
            'Permissions-Policy' => 'camera=(self), microphone=(self), display-capture=(self), geolocation=(), interest-cohort=()',
            'Cross-Origin-Opener-Policy' => 'same-origin',
            // Browsers that support it refuse any script without integrity metadata, so a
            // module missing from the import map does not run.
            'Integrity-Policy' => 'blocked-destinations=(script)',
        ];
    }

    private function dispatch(Request $request): Response
    {
        $match = $this->router->match($request->method, $request->path);

        if ($match === 404) {
            throw new HttpError(404, "That page doesn't exist.");
        }
        if (!is_array($match)) {
            throw new HttpError(405, 'Method not allowed.');
        }

        [$route, $params] = $match;

        if ($route->session) {
            Session::start($request);
            Auth::verify($this->app->sessions());
        }

        if ($route->auth && Auth::id() === null) {
            Session::discardIfNew($request);

            return $request->wantsJson()
                ? Response::json(['error' => 'You are not signed in.'], 401)
                : Response::redirect('/login');
        }

        if ($route->session && $route->method !== 'GET' && !Csrf::validate($request)) {
            // 403, not Laravel-style 419: Apache rewrites unknown status codes to 500.
            throw new HttpError(403, 'Your session expired. Refresh the page and try again.');
        }

        [$class, $method] = $route->handler;

        return (new $class($this->app))->{$method}($request, $params);
    }

    private function error(Request $request, int $status, string $message, bool $reauth = false): Response
    {
        if ($request->wantsJson() || $request->isJson()) {
            return Response::json(['error' => $message] + ($reauth ? ['reauth' => true] : []), $status);
        }

        return View::page('error', ['title' => "{$status} · AMS", 'status' => $status, 'message' => $message, 'csrf' => ''], $status);
    }
}
