<?php

declare(strict_types=1);

namespace Deost\Ams\Controllers;

use Deost\Ams\Http\HttpError;
use Deost\Ams\Http\Request;
use Deost\Ams\Http\Response;
use Deost\Ams\Http\View;

/**
 * Public, verifiable data: nobody needs an account to audit AMS.
 *
 *  /ledger        every signed random.org batch, with gap detection
 *  /transparency  the key-transparency log and its signed tree head
 */
final class PublicController extends Controller
{
    /** The signed server document other AMS servers use to pin this one. */
    public function serverDocument(): Response
    {
        return Response::json($this->app->federation()->document())->withHeader('Access-Control-Allow-Origin', '*');
    }

    /**
     * Server-to-server: who is this user, as the transparency log vouches.
     *
     * @param array<string, string> $params
     */
    public function federatedUser(Request $request, array $params): Response
    {
        $federation = $this->app->federation();
        $peer = $federation->authenticate($request);
        $username = strtolower((string) ($params['username'] ?? ''));
        if (preg_match('/^[a-z0-9_]{3,24}$/', $username) !== 1) {
            throw new HttpError(404, 'No such user here.');
        }

        return Response::json($federation->describeUser($username, $request->queryInt('since') ?? 0, $peer));
    }

    /** Server-to-server: a page of the transparency log, for a peer checking completeness. */
    public function federatedLog(Request $request): Response
    {
        $federation = $this->app->federation();
        $peer = $federation->authenticate($request);
        $treeSize = $request->query('tree_size') === null ? null : ($request->queryInt('tree_size') ?? -1);

        return Response::json($federation->describeLog($request->queryInt('start') ?? -1, $request->queryInt('end') ?? -1, $treeSize, $peer));
    }

    public function ledgerPage(Request $request): Response
    {
        return View::page('ledger', [
            'title' => 'Entropy ledger · AMS',
            'bodyClass' => 'page-public',
            'modules' => ['ledger.js'],
        ]);
    }

    public function transparencyPage(Request $request): Response
    {
        return View::page('transparency', [
            'title' => 'Key transparency · AMS',
            'bodyClass' => 'page-public',
            'modules' => ['transparency-page.js'],
        ]);
    }

    public function ledger(Request $request): Response
    {
        $offset = max(0, $request->queryInt('offset') ?? 0);

        return Response::json([
            'summary' => $this->app->ledger()->summary(),
            'batches' => $this->app->ledger()->page($offset, 20),
            'verification' => [
                'algorithm' => 'RSASSA-PKCS1-v1_5 with SHA-512 over the "random" JSON string',
                'certificate' => 'https://api.random.org/server.crt',
                'docs' => 'https://api.random.org/signatures',
            ],
        ])->withHeader('Access-Control-Allow-Origin', '*');
    }

    /** @param array<string, string> $params */
    public function batch(Request $request, array $params): Response
    {
        $batch = $this->app->ledger()->find($this->intParam($params, 'serial'));
        if ($batch === null) {
            return Response::json(['error' => 'No such batch.'], 404);
        }

        return Response::json(['batch' => [
            'serial' => $batch['serial'],
            'completion_time' => $batch['completion_time'],
            'random' => $batch['random_json'],
            'signature' => $batch['signature'],
        ]])->withHeader('Access-Control-Allow-Origin', '*');
    }

    public function transparencyHead(Request $request): Response
    {
        $log = $this->app->transparency();

        return Response::json(['head' => $log->head(), 'witnesses' => $log->witnessed(), 'witness_keys' => $log->witnessKeys()])->withHeader('Access-Control-Allow-Origin', '*');
    }

    /** A witness posts its cosignature of a head it has verified against its own copy of the log. */
    public function transparencyCosign(Request $request): Response
    {
        $witness = base64_decode($request->string('witness_public'), true);
        $signature = base64_decode($request->string('signature'), true);
        $root = $request->string('root_hash');
        if ($witness === false || $signature === false || preg_match('/^[0-9a-f]{64}$/', $root) !== 1) {
            throw new HttpError(422, 'Malformed cosignature.');
        }
        try {
            $accepted = $this->app->transparency()->cosign($witness, (int) $request->input('tree_size', 0), $root, $signature);
        } catch (\InvalidArgumentException $e) {
            throw new HttpError(422, $e->getMessage());
        }
        if (!$accepted) {
            throw new HttpError(403, 'This log does not list that witness.');
        }

        return Response::json(['ok' => true], 201)->withHeader('Access-Control-Allow-Origin', '*');
    }

    public function transparencyEntries(Request $request): Response
    {
        $offset = max(0, $request->queryInt('offset') ?? 0);

        return Response::json([
            'head' => $this->app->transparency()->head(),
            'entries' => $this->app->transparency()->entries($offset, 100),
        ])->withHeader('Access-Control-Allow-Origin', '*');
    }
}
