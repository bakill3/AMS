<?php

declare(strict_types=1);

namespace Deost\Ams\Controllers;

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
        return Response::json(['head' => $this->app->transparency()->head()])->withHeader('Access-Control-Allow-Origin', '*');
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
