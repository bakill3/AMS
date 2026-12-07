<?php

declare(strict_types=1);

namespace Deost\Ams\Controllers;

use Deost\Ams\Http\Auth;
use Deost\Ams\Http\HttpError;
use Deost\Ams\Http\Request;
use Deost\Ams\Http\Response;
use Deost\Ams\Mls\ConversationUid;
use Deost\Ams\Mls\DeliveryService;
use Deost\Ams\Mls\RelayGate;

/** HTTP face of the MLS delivery service. Blobs travel as base64; the service decodes and validates them. */
final class MlsController extends Controller
{
    public function devices(Request $request): Response
    {
        return Response::json(['devices' => $this->app->mls()->devicesOf($this->userId())]);
    }

    /**
     * Register this browser's device. A new device needs a recent password or passkey
     * proof (signing in is one), so a stolen session and identity key cannot add one;
     * registering the device this browser already has again does not. Either way the
     * session is bound to the device and ends when the device is revoked; it acts for the
     * device (see requireActsFor) only with that recent proof.
     */
    public function registerDevice(Request $request): Response
    {
        $userId = $this->userId();
        $deviceId = $request->string('device_id');
        $existing = $this->app->devices()->find($userId, $deviceId);
        if ($existing === null) {
            $this->requireRecentAuth();
        }
        // The binding signature is public once sent, so anyone with the session could
        // replay it: without a fresh password proof the label stays as it was.
        $label = $existing !== null && !$this->recentlyAuthenticated() ? (string) $existing['label'] : $request->string('label');
        $device = $this->app->mls()->registerDevice(
            $userId,
            $deviceId,
            $label,
            $request->string('mls_signature_public'),
            $request->string('registration_signature'),
        );
        $this->bindTo($deviceId);

        return Response::json(['device' => $device], 201);
    }

    /** @param array<string, string> $params */
    public function revokeDevice(Request $request, array $params): Response
    {
        $this->requireRecentAuth();
        $userId = $this->userId();
        $deviceId = (string) ($params['device'] ?? '');
        $affected = $this->app->mls()->revokeDevice($userId, $deviceId);
        // Sessions that registered or used the device end with it. This one, which has
        // just proved the password, stays.
        $this->app->sessions()->endForDevice($userId, $deviceId, Auth::token());

        return Response::json(['ok' => true, 'conversations' => $affected]);
    }

    /** @param array<string, string> $params */
    public function publishKeyPackages(Request $request, array $params): Response
    {
        $count = $this->app->mls()->publishKeyPackages(
            $this->userId(),
            (string) ($params['device'] ?? ''),
            self::stringList($request->input('key_packages')),
            $request->input('replace') === true,
        );
        $this->bindTo((string) ($params['device'] ?? ''));

        return Response::json(['published' => $count]);
    }

    public function claimKeyPackages(Request $request): Response
    {
        return Response::json($this->app->mls()->claimKeyPackages($this->userId(), self::stringList($request->input('usernames'))));
    }

    /** @param array<string, string> $params */
    public function welcomes(Request $request, array $params): Response
    {
        $welcomes = $this->app->mls()->welcomes($this->userId(), (string) ($params['device'] ?? ''));

        return Response::json(['welcomes' => $welcomes]);
    }

    /** @param array<string, string> $params */
    public function ackWelcome(Request $request, array $params): Response
    {
        $this->requireActsFor((string) ($params['device'] ?? ''));
        $this->app->mls()->ackWelcome($this->userId(), (string) ($params['device'] ?? ''), $this->intParam($params, 'id'));

        return Response::json(['ok' => true]);
    }

    public function create(Request $request): Response
    {
        $result = $this->app->mls()->create(
            $this->userId(),
            $request->string('device_id'),
            $request->string('kind'),
            self::stringList($request->input('usernames')),
            $request->input('title') === null ? null : $request->string('title'),
            $request->string('group_id'),
            $request->string('commit'),
            self::welcomeMap($request->input('welcome'), $request->input('welcome_to')),
            $request->input('community_id') === null ? null : (int) $request->input('community_id'),
            $request->input('broadcast') === true,
            ConversationUid::parse($request->input('conversation_uid')),
        );
        $this->bindTo($request->string('device_id'));

        return Response::json($result, 201);
    }

    public function policy(Request $request): Response
    {
        return Response::json(['policy' => $this->app->suitePolicy()->toArray()]);
    }

    /** @param array<string, string> $params */
    public function migrate(Request $request, array $params): Response
    {
        $result = $this->app->mls()->migrate(
            $this->userId(),
            $request->string('device_id'),
            $this->intParam($params, 'id'),
            (int) $request->input('epoch', 0),
            $request->string('group_id'),
            $request->string('commit'),
            self::welcomeMap($request->input('welcome'), $request->input('welcome_to')),
            ConversationUid::parse($request->input('conversation_uid')),
        );
        $this->bindTo($request->string('device_id'));

        return Response::json($result);
    }

    /** @param array<string, string> $params */
    public function commit(Request $request, array $params): Response
    {
        $result = $this->app->mls()->commit(
            $this->userId(),
            $request->string('device_id'),
            $this->intParam($params, 'id'),
            (int) $request->input('epoch', 0),
            $request->string('commit'),
            self::welcomeMap($request->input('welcome'), $request->input('welcome_to')),
            self::stringList($request->input('add_usernames')),
            self::stringList($request->input('remove_usernames')),
            self::deviceRefs($request->input('remove_devices')),
        );
        $this->bindTo($request->string('device_id'));

        return Response::json($result);
    }

    /** @param array<string, string> $params */
    public function pushSync(Request $request, array $params): Response
    {
        $this->app->mls()->pushSync(
            $this->userId(),
            (string) ($params['device'] ?? ''),
            (int) $request->input('to_device', 0),
            (int) $request->input('conversation_id', 0),
            $request->string('blob'),
        );
        $this->bindTo((string) ($params['device'] ?? ''));

        return Response::json(['ok' => true], 201);
    }

    /**
     * Hand out the history blobs waiting for this device. Each goes once, so this is a
     * POST behind the CSRF check, not a GET another site could trigger.
     *
     * @param array<string, string> $params
     */
    public function pullSync(Request $request, array $params): Response
    {
        $this->requireActsFor((string) ($params['device'] ?? ''));
        $sync = $this->app->mls()->pullSync($this->userId(), (string) ($params['device'] ?? ''));

        return Response::json(['sync' => $sync, 'classical_seals' => $this->app->mls()->sealPolicy()->value]);
    }

    /** @param array<string, string> $params */
    public function send(Request $request, array $params): Response
    {
        $result = $this->app->mls()->send(
            $this->userId(),
            $request->string('device_id'),
            $this->intParam($params, 'id'),
            (int) $request->input('epoch', 0),
            $request->string('message'),
        );
        $this->bindTo($request->string('device_id'));

        return Response::json($result, 201);
    }

    /** @param array<string, string> $params */
    public function deliveryKey(Request $request, array $params): Response
    {
        $result = $this->app->mls()->registerDeliveryKey(
            $this->userId(),
            $this->intParam($params, 'id'),
            (int) $request->input('epoch', 0),
            $request->string('key'),
        );

        return Response::json($result);
    }

    /**
     * Sealed sender. Unauthenticated on purpose; the tag proves the poster holds this
     * epoch's delivery key, which only group members can derive. Limits are per group and
     * per address because there is no user to charge them to.
     *
     * @param array<string, string> $params
     */
    public function sendSealed(Request $request, array $params): Response
    {
        $id = $this->intParam($params, 'id');
        if (!$this->app->rateLimiter()->attempt('sealed-ip:' . $request->rateKey(), 120, 10)) {
            throw new HttpError(429, 'Slow down a little - this group is receiving messages very quickly.');
        }

        return Response::json($this->sealedPost($id, $request->all()), 201);
    }

    /** The relay gate's key, signed by the log key, and the relays this deployment suggests. */
    public function relayKey(): Response
    {
        return Response::json(['relay' => $this->app->relayGate()->describe()])->withHeader('Access-Control-Allow-Origin', '*');
    }

    /**
     * A sealed-sender post that arrived through a privacy relay. The per-address limit
     * is charged to the relay, which carries many browsers, so it is wider than the
     * direct one; the per-group limit is the same either way. The answer is always 200
     * with a sealed body, so the relay cannot tell an accepted post from a refused one.
     */
    public function relayInbox(Request $request): Response
    {
        if (!$this->app->rateLimiter()->attempt('relay-ip:' . $request->rateKey(), 1200, 10)) {
            throw new HttpError(429, 'This relay is forwarding faster than the server accepts.');
        }
        $sealed = $this->app->relayGate()->handle($request->string('sealed'), function (string $path, array $body): array {
            $id = RelayGate::conversationFor($path);

            return ['status' => 201, 'body' => $this->sealedPost($id, $body)];
        });

        return Response::json(['sealed' => $sealed]);
    }

    /**
     * @param array<string, mixed> $body
     * @return array<string, mixed>
     */
    private function sealedPost(int $id, array $body): array
    {
        $string = static fn (string $key): string => is_string($body[$key] ?? null) ? $body[$key] : throw new HttpError(422, "Missing {$key}.");
        // The per-group limit is charged only after the tag verifies: anyone can send a
        // forged tag, and charging those would let a stranger silence the group.
        $admit = function () use ($id): void {
            if (!$this->app->rateLimiter()->attempt("sealed:{$id}", DeliveryService::SEALED_PER_GROUP, DeliveryService::SEALED_WINDOW)) {
                throw new HttpError(429, 'Slow down a little - this group is receiving messages very quickly.');
            }
        };

        return $this->app->mls()->sendSealed($id, (int) ($body['epoch'] ?? 0), $string('message'), $string('tag'), $admit);
    }

    /**
     * Remember that this session used one of its account's devices, so revoking that
     * device ends the session. Called after the service accepted the device as the user's.
     */
    private function bindTo(string $deviceId): void
    {
        if (($token = Auth::token()) !== null && preg_match('/^[0-9a-f]{32}$/', $deviceId) === 1) {
            $this->app->sessions()->bind($token, $deviceId, $this->app->sessions()->recentlyAuthenticated($token));
        }
    }

    /**
     * Acking a device's Welcomes and taking its history decide what that device ends up
     * with, so only a session acting for it may: the one that registered it, or one that
     * used it right after proving the password or a passkey (signing in counts). Another
     * session of the account, such as a stolen cookie, gets the re-authentication prompt
     * (internal review 2, finding 12).
     */
    private function requireActsFor(string $deviceId): void
    {
        $token = Auth::token();
        if ($token === null || !$this->app->sessions()->actsFor($token, $deviceId)) {
            $this->requireRecentAuth();
        }
        $this->bindTo($deviceId);
    }

    /** @return list<string> */
    private static function stringList(mixed $value): array
    {
        if ($value === null) {
            return [];
        }
        if (!is_array($value)) {
            throw new HttpError(422, 'Expected a list.');
        }

        return array_values(array_map(static fn (mixed $v): string => is_string($v) ? $v : throw new HttpError(422, 'Expected strings.'), $value));
    }

    /**
     * One Welcome covers every device added by a commit, so the client sends it once
     * with the list of device rows it is for. A post-quantum Welcome runs to hundreds
     * of kilobytes; repeating it per device made a large group a multi-megabyte request.
     *
     * @return array<int|string, string> device row id (or name@host/device) => base64 welcome
     */
    private static function welcomeMap(mixed $welcome, mixed $devices): array
    {
        if ($welcome === null && $devices === null) {
            return [];
        }
        if (!is_string($welcome) || !is_array($devices) || $devices === []) {
            throw new HttpError(422, 'Expected a base64 welcome and the device ids it is for.');
        }
        $out = [];
        foreach (self::deviceRefs($devices) as $deviceId) {
            $out[$deviceId] = $welcome;
        }

        return $out;
    }

    /**
     * Device references: a positive row id for a device on this server, or
     * `name@host/device_id` for a device on another one.
     *
     * @return list<int|string>
     */
    private static function deviceRefs(mixed $value): array
    {
        if ($value === null) {
            return [];
        }
        if (!is_array($value)) {
            throw new HttpError(422, 'Expected a list of devices.');
        }
        $out = [];
        foreach ($value as $ref) {
            if (is_int($ref) && $ref > 0) {
                $out[] = $ref;
            } elseif (is_string($ref) && preg_match('#^[a-z0-9_]{3,24}@[a-z0-9.:-]{1,253}/[0-9a-f]{32}$#', $ref) === 1) {
                $out[] = $ref;
            } else {
                throw new HttpError(422, 'Device ids must be positive integers or name@host/device.');
            }
        }

        return $out;
    }
}
