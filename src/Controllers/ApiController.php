<?php

declare(strict_types=1);

namespace Deost\Ams\Controllers;

use Deost\Ams\Federation\FederationException;
use Deost\Ams\Http\HttpError;
use Deost\Ams\Http\Request;
use Deost\Ams\Http\Response;

final class ApiController extends Controller
{
    /** Most leaves one request returns. */
    public const LEAF_PAGE = 500;

    public function me(Request $request): Response
    {
        $id = $this->userId();

        return Response::json(['user' => $this->app->users()->findById($id), 'vault' => $this->app->accounts()->vaultFor($id)]);
    }

    /** Look a `name@server` address up on the other server, verifying its log along the way. */
    public function remoteUser(Request $request): Response
    {
        $userId = $this->userId();
        // Only lookups that reach the other server count against the user.
        $limit = function () use ($userId): void {
            if (!$this->app->rateLimiter()->attempt('fed-lookup:' . $userId, 30, 60)) {
                throw new HttpError(429, 'Too many remote lookups. Try again in a minute.');
            }
        };
        try {
            $address = $request->query('address') ?? '';
            $shared = $this->app->conversations()->sharesConversationWith($userId, strtolower(trim($address)));

            return Response::json($this->app->federation()->recentLookup($address, $shared, $limit));
        } catch (FederationException $e) {
            throw new HttpError(502, $e->getMessage());
        }
    }

    public function recoveryStatus(Request $request): Response
    {
        return Response::json(['recovery' => $this->app->accounts()->recoveryStatus($this->userId())]);
    }

    public function recoverySetup(Request $request): Response
    {
        $this->requireRecentAuth();
        return Response::json(['recovery' => $this->app->accounts()->setRecovery($this->userId(), $request->all())], 201);
    }

    public function recoveryRemove(Request $request): Response
    {
        $this->requireRecentAuth();
        return Response::json(['recovery' => $this->app->accounts()->removeRecovery($this->userId())]);
    }

    /**
     * Private contact discovery. The client hashes the username it wants and sends the
     * first byte; it gets the whole bucket and matches locally. No presence here: that
     * would tell the caller who in the bucket is online, and the server which one mattered.
     */
    public function discover(Request $request): Response
    {
        $me = $this->userId();
        $this->throttle("discover:{$me}", 90, 600, 'You are looking people up a little too quickly.');

        $bucket = $request->queryInt('bucket');
        if ($bucket === null || $bucket > 255) {
            throw new HttpError(422, 'bucket must be a number from 0 to 255.');
        }

        return Response::json(['users' => $this->app->users()->discover($bucket, $me)]);
    }

    public function presence(Request $request): Response
    {
        return Response::json(['online' => $this->app->presence()->online($this->app->conversations()->peerIds($this->userId()))]);
    }

    public function entropy(Request $request): Response
    {
        return Response::json(['entropy' => $this->app->entropy()->stats(), 'ledger' => $this->app->ledger()->summary()]);
    }

    /** Reserve one chunk of signed atmospheric noise for a new conversation key. */
    public function draw(Request $request): Response
    {
        $me = $this->userId();
        $this->throttle("draw:{$me}", 40, 600, 'You are creating keys a little too quickly.');

        return Response::json(['draw' => $this->app->entropy()->draw($me)]);
    }

    /**
     * One consistent snapshot of the transparency log: the signed head, a consistency
     * proof from the head the browser saw last, and inclusion proofs for the requested users.
     */
    public function transparencyAudit(Request $request): Response
    {
        $me = $this->userId();
        $log = $this->app->transparency();
        $from = $request->queryInt('from');
        $ids = array_slice(array_unique(array_map('intval', array_filter(explode(',', (string) $request->query('users', '')), 'ctype_digit'))), 0, 60);

        // Every read below sees the same instant: the proofs match the head, and a device
        // revoked mid-request is either revoked in both the log and the device list or in neither.
        $pdo = $this->app->pdo();
        $pdo->exec('START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY');
        try {
            $head = $log->head();
            $entries = [];
            foreach ($ids as $id) {
                $entries[$id] = array_values(array_filter($log->entriesFor($id), static fn ($e) => $e['index'] < $head['tree_size']));
            }
            $body = [
                'head' => $head,
                'witnesses' => $log->witnessed(),
                'witness_keys' => $log->witnessKeys(),
                'consistency' => $from !== null && $from > 0 && $from <= $head['tree_size'] ? $log->consistency($from) : null,
                'entries' => (object) $entries,
                // What the server says is active, so the full-log scan can compare it with the log.
                'own_devices' => array_values(array_map(static fn (array $d) => (string) $d['device_id'], $this->app->mls()->devicesOf($me))),
            ];
        } finally {
            $pdo->exec('COMMIT');
        }

        return Response::json($body);
    }

    /**
     * Leaves [start, end) of the transparency log, so a browser can rebuild the tree and
     * see every entry naming its account (internal review #3). With tree_size, also a
     * consistency proof from `end` to that size, for a scan that stops short of the head.
     * Read-only; the full log is already public at /api/transparency/entries.
     */
    public function transparencyLeaves(Request $request): Response
    {
        $me = $this->userId();
        $this->throttle("tlog-leaves:{$me}", 120, 60, 'Too many log requests. Try again in a minute.');

        $start = $request->queryInt('start');
        $end = $request->queryInt('end');
        $treeSize = $request->query('tree_size') === null ? null : $request->queryInt('tree_size');
        $log = $this->app->transparency();
        $size = $log->size();
        if ($start === null || $end === null || $end <= $start || $end - $start > self::LEAF_PAGE || $end > $size) {
            throw new HttpError(422, sprintf('Give start < end <= %d, at most %d leaves apart.', $size, self::LEAF_PAGE));
        }
        if ($request->query('tree_size') !== null && ($treeSize === null || $treeSize < $end || $treeSize > $size)) {
            throw new HttpError(422, 'tree_size must be between end and the current log size.');
        }

        return Response::json([
            'entries' => $log->leafRange($start, $end),
            'consistency' => $treeSize === null ? null : $log->consistencyBetween($end, $treeSize),
        ]);
    }

    public function conversations(Request $request): Response
    {
        return Response::json(['conversations' => $this->app->chat()->inbox($this->userId())]);
    }

    /** @param array<string, string> $params */
    public function conversation(Request $request, array $params): Response
    {
        $id = $this->intParam($params, 'id');
        $conversation = $this->app->chat()->conversation($this->userId(), $id);
        // Opening a conversation with members elsewhere proves their keys against their
        // own logs, once; the answer then carries the result.
        if (($conversation['remote_members'] ?? []) !== [] && array_filter($conversation['remote_members'], static fn (array $m) => !$m['verified']) !== [] && $this->app->federation()->enabled()) {
            $this->app->federatedConversations()->verifyPending($id);
            $conversation = $this->app->chat()->conversation($this->userId(), $id);
        }

        return Response::json(['conversation' => $conversation]);
    }

    public function createConversation(Request $request): Response
    {
        $me = $this->userId();
        $this->throttle("start:{$me}", 30, 600, 'You are starting conversations a little too quickly.');

        $result = $this->app->chat()->create(
            $me,
            $request->string('kind') ?: 'direct',
            self::stringList($request->input('usernames')),
            is_string($request->input('title')) ? $request->input('title') : null,
            $request->string('draw_id'),
            self::stringMap($request->input('sealed_keys')),
        );

        return Response::json($result, $result['created'] ? 201 : 200);
    }

    /** @param array<string, string> $params */
    public function rotate(Request $request, array $params): Response
    {
        $conversation = $this->app->chat()->rotate(
            $this->userId(),
            $this->intParam($params, 'id'),
            (int) $request->input('expected_epoch', 0),
            $request->string('draw_id'),
            self::stringMap($request->input('sealed_keys')),
            self::stringList($request->input('add_usernames')),
        );

        return Response::json(['conversation' => $conversation]);
    }

    /** @param array<string, string> $params */
    public function leave(Request $request, array $params): Response
    {
        $this->app->chat()->leave($this->userId(), $this->intParam($params, 'id'));

        return Response::json(['ok' => true]);
    }

    /** @param array<string, string> $params */
    public function messages(Request $request, array $params): Response
    {
        return Response::json($this->app->chat()->history(
            $this->userId(),
            $this->intParam($params, 'id'),
            $request->queryInt('before'),
            $request->queryInt('after'),
            $request->queryInt('limit') ?? 50,
        ));
    }

    /** @param array<string, string> $params */
    public function send(Request $request, array $params): Response
    {
        $me = $this->userId();
        $this->throttle("send:{$me}", 40, 10, 'Slow down a little - you are sending messages very quickly.');

        $message = $this->app->chat()->send(
            $me,
            $this->intParam($params, 'id'),
            (int) $request->input('epoch', 0),
            (int) $request->input('counter', 0),
            self::binary($request->string('nonce')),
            self::binary($request->string('ciphertext')),
            self::binary($request->string('signature')),
        );

        return Response::json(['message' => $message], 201);
    }

    /** @param array<string, string> $params */
    public function read(Request $request, array $params): Response
    {
        $messageId = $request->input('message_id');
        if (!is_int($messageId) || $messageId < 1) {
            throw new HttpError(422, 'message_id must be a positive integer.');
        }

        $this->app->chat()->markRead($this->userId(), $this->intParam($params, 'id'), $messageId);

        return Response::json(['ok' => true]);
    }

    /** STUN and short-lived TURN credentials for calls; none means peers connect directly. */
    public function iceServers(Request $request): Response
    {
        $ice = $this->app->iceServers();

        return Response::json(['ice_servers' => $ice->forUser($this->userId()), 'relay' => $ice->relayAvailable()]);
    }

    /** @param array<string, string> $params */
    public function typing(Request $request, array $params): Response
    {
        $this->app->chat()->typing($this->userId(), $this->intParam($params, 'id'));

        return Response::json(['ok' => true]);
    }

    /** @param array<string, string> $params */
    public function upload(Request $request, array $params): Response
    {
        $me = $this->userId();
        $this->throttle("upload:{$me}", 30, 600, 'You are uploading files a little too quickly.');

        $this->app->chat()->uploadAttachment($me, $this->intParam($params, 'id'), $params['attachment'] ?? '', $request->body());

        return Response::json(['ok' => true], 201);
    }

    /** @param array<string, string> $params */
    public function download(Request $request, array $params): Response
    {
        $path = $this->app->chat()->attachmentPath($this->userId(), $params['attachment'] ?? '');
        $blob = file_get_contents($path);
        if ($blob === false) {
            throw new HttpError(404, 'Attachment not found.');
        }

        return new Response($blob, 200, [
            'Content-Type' => 'application/octet-stream',
            'Cache-Control' => 'private, max-age=31536000, immutable',
        ]);
    }

    /** @param array<string, string> $params */
    public function startUpload(Request $request, array $params): Response
    {
        $me = $this->userId();
        $this->throttle("upload:{$me}", 30, 600, 'You are uploading files a little too quickly.');
        $chunks = $request->input('chunks');

        return Response::json($this->app->chat()->startUpload($me, $this->intParam($params, 'id'), $request->string('id'), is_int($chunks) ? $chunks : 0), 201);
    }

    /** @param array<string, string> $params */
    public function uploadStatus(Request $request, array $params): Response
    {
        return Response::json($this->app->chat()->uploadStatus($this->userId(), $params['attachment'] ?? ''));
    }

    /** @param array<string, string> $params */
    public function uploadChunk(Request $request, array $params): Response
    {
        $me = $this->userId();
        // Generous: a 2 GB file is 2048 chunks, and a retried chunk counts again.
        $this->throttle("chunk:{$me}", 6000, 600, 'You are uploading a little too quickly.');
        $this->app->chat()->uploadChunk($me, $params['attachment'] ?? '', $this->intParam($params, 'index'), $request->body());

        return Response::json(['ok' => true]);
    }

    /** @param array<string, string> $params */
    public function completeUpload(Request $request, array $params): Response
    {
        $this->app->chat()->completeUpload($this->userId(), $params['attachment'] ?? '');

        return Response::json(['ok' => true]);
    }

    /** @param array<string, string> $params */
    public function downloadChunk(Request $request, array $params): Response
    {
        $blob = file_get_contents($this->app->chat()->chunkPath($this->userId(), $params['attachment'] ?? '', $this->intParam($params, 'index')));
        if ($blob === false) {
            throw new HttpError(404, 'Attachment not found.');
        }

        return new Response($blob, 200, [
            'Content-Type' => 'application/octet-stream',
            'Cache-Control' => 'private, max-age=31536000, immutable',
        ]);
    }

    public function passkeys(Request $request): Response
    {
        return Response::json(['passkeys' => $this->app->passkeyRepository()->forUser($this->userId())]);
    }

    public function passkeyOptions(Request $request): Response
    {
        $this->requireRecentAuth();
        $user = $this->app->users()->findById($this->userId()) ?? throw new HttpError(401, 'Unknown user.');

        return Response::json(['options' => $this->app->passkeys($request->host())->registrationOptions($user)]);
    }

    public function addPasskey(Request $request): Response
    {
        $this->requireRecentAuth();
        $id = $this->app->passkeys($request->host())->register($this->userId(), $request->all());

        return Response::json(['id' => $id, 'passkeys' => $this->app->passkeyRepository()->forUser($this->userId())], 201);
    }

    /** @param array<string, string> $params */
    public function deletePasskey(Request $request, array $params): Response
    {
        $this->requireRecentAuth();
        $this->app->passkeyRepository()->delete($this->intParam($params, 'id'), $this->userId());

        return Response::json(['passkeys' => $this->app->passkeyRepository()->forUser($this->userId())]);
    }

    private function throttle(string $key, int $max, int $window, string $message): void
    {
        if (!$this->app->rateLimiter()->attempt($key, $max, $window)) {
            throw new HttpError(429, $message);
        }
    }

    private static function binary(string $b64): string
    {
        $raw = base64_decode($b64, true);
        if ($raw === false) {
            throw new HttpError(422, 'Malformed base64 field.');
        }

        return $raw;
    }

    /** @return list<string> */
    private static function stringList(mixed $value): array
    {
        return is_array($value) ? array_values(array_filter($value, 'is_string')) : [];
    }

    /** @return array<string, string> */
    private static function stringMap(mixed $value): array
    {
        return is_array($value) ? array_filter($value, 'is_string') : [];
    }
}
