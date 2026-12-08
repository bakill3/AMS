<?php

declare(strict_types=1);

namespace Deost\Ams\Federation;

use Deost\Ams\Http\HttpError;
use Deost\Ams\Mls\ConversationUid;
use Deost\Ams\Mls\DeliveryService;
use Deost\Ams\Mls\KeyPackageThrottle;
use Deost\Ams\Realtime\EventBus;
use Deost\Ams\Repository\ConversationRepository;
use Deost\Ams\Repository\DeviceRepository;
use Deost\Ams\Repository\MessageRepository;
use Deost\Ams\Repository\UserRepository;
use Deost\Ams\Support\RateLimiter;

/**
 * Conversations whose members live on more than one server.
 *
 * The server of whoever started the conversation is its origin. It orders commits and
 * messages for the MLS group exactly as it does for a local group. Every other server
 * with a member keeps a mirror row that points back at the origin. A member on a mirror
 * acts by having their server forward the action to the origin, which stores it and
 * fans it out to the other mirrors through a signed outbox that keeps per-host order.
 * Servers only relay opaque MLS commits, welcomes and messages; keys stay in browsers.
 *
 * On the wire, people are addresses (name@host) and devices are {address, device_id}.
 * Each server keeps its own users' devices in conversation_devices and everyone else's
 * in conversation_remote_devices, so either side can tell when a revoked device still
 * sits in the tree and block sending until a commit removes it.
 *
 * Adding and removing people is for members on the origin. Members elsewhere can send,
 * re-key with a self-update, bring in their own new devices and drop revoked devices.
 */
final class FederatedConversations
{
    public function __construct(
        private readonly Federation $federation,
        private readonly ConversationRepository $conversations,
        private readonly MessageRepository $messages,
        private readonly DeviceRepository $devices,
        private readonly UserRepository $users,
        private readonly Outbox $outbox,
        private readonly EventBus $events,
        private readonly OutboxDelivery $delivery,
        private readonly ?KeyPackageThrottle $claims = null,
        private readonly ?RateLimiter $limiter = null,
    ) {
    }

    public function enabled(): bool
    {
        return $this->federation->enabled();
    }

    public function host(): string
    {
        return $this->federation->host();
    }

    /** The federated address of a local user. */
    public function addressOf(string $username): string
    {
        return $username . '@' . $this->host();
    }

    /**
     * Split names into local usernames and remote addresses. A name@this-server is
     * local. Remote addresses need federation to be configured.
     *
     * @param list<string> $names
     * @return array{0: list<string>, 1: list<string>}
     */
    public function split(array $names): array
    {
        $local = [];
        $remote = [];
        foreach ($names as $name) {
            $name = strtolower(trim($name));
            if (!str_contains($name, '@')) {
                $local[] = $name;
                continue;
            }
            if (!$this->enabled()) {
                throw new HttpError(422, 'This server does not federate, so only local usernames work here.');
            }
            try {
                [$username, $host] = Federation::splitAddress($name);
            } catch (FederationException $e) {
                throw new HttpError(422, $e->getMessage());
            }
            if ($host === $this->host()) {
                $local[] = $username;
            } else {
                $remote[] = "{$username}@{$host}";
            }
        }

        return [array_values(array_unique($local)), array_values(array_unique($remote))];
    }

    /**
     * Look remote people up on their servers and prove their keys and devices against
     * their transparency logs. Raw 32-byte keys are returned.
     *
     * @param list<string> $addresses
     * @return list<array{address: string, host: string, username: string, display_name: string, box_public: string, sign_public: string, devices: list<array<string, mixed>>}>
     */
    public function resolve(array $addresses): array
    {
        $out = [];
        foreach (array_values(array_unique($addresses)) as $address) {
            try {
                $found = $this->federation->lookup($address);
            } catch (FederationException $e) {
                throw new HttpError(502, $e->getMessage());
            }
            $box = base64_decode((string) $found['user']['box_public'], true);
            $sign = base64_decode((string) $found['user']['sign_public'], true);
            if ($box === false || strlen($box) !== 32 || $sign === false || strlen($sign) !== 32) {
                throw new HttpError(502, "{$found['host']} served malformed keys.");
            }
            $out[] = [
                'address' => $found['address'],
                'host' => $found['host'],
                'username' => (string) $found['user']['username'],
                'display_name' => (string) $found['user']['display_name'],
                'box_public' => $box,
                'sign_public' => $sign,
                'devices' => $found['devices'],
            ];
        }

        return $out;
    }

    /**
     * Claim one key package per device of each remote address, through their servers.
     * Shaped like local devices so the browser builds the group the same way; `id` is
     * `address/device_id`, which is also what a welcome for that device is keyed by.
     * Only devices the member's own log binds, with the key it binds, are passed on.
     *
     * @param list<string> $addresses
     * @return list<array<string, mixed>>
     */
    public function claimKeyPackages(array $addresses): array
    {
        $byHost = [];
        foreach ($this->resolve($addresses) as $m) {
            $byHost[$m['host']][] = $m;
        }
        $out = [];
        foreach ($byHost as $host => $list) {
            array_push($out, ...$this->claimKeyPackagesFrom($host, $list));
        }

        return $out;
    }

    /**
     * @param list<array{address: string, username: string, devices: list<array<string, mixed>>}> $members resolved members on $host
     * @return list<array<string, mixed>>
     */
    private function claimKeyPackagesFrom(string $host, array $members): array
    {
        $vouched = [];
        foreach ($members as $m) {
            foreach ($m['devices'] as $d) {
                $vouched[$m['username'] . '/' . $d['device_id']] = ['address' => $m['address'], 'mls_signature_public' => $d['mls_signature_public']];
            }
        }
        $reply = $this->call($host, '/api/federation/key-packages', ['usernames' => array_column($members, 'username')]);
        $out = [];
        foreach (self::arrayField($reply, 'devices') as $d) {
            $claimed = self::vouchedClaim($vouched, $d);
            if ($claimed !== null) {
                $out[] = $claimed;
            }
        }

        return $out;
    }

    /**
     * One device of a peer's key package reply, shaped like a local device, or null when
     * the entry is malformed or names a device the log lookup did not vouch for under the
     * same signature key. That way the peer cannot slip a device of its own into the group.
     *
     * @param array<string, array{address: string, mls_signature_public: mixed}> $vouched keyed username/device_id
     * @return array<string, mixed>|null
     */
    private static function vouchedClaim(array $vouched, mixed $d): ?array
    {
        if (!is_array($d) || !is_string($d['username'] ?? null) || !is_string($d['device_id'] ?? null) || !is_string($d['mls_signature_public'] ?? null)) {
            return null;
        }
        $known = $vouched[$d['username'] . '/' . $d['device_id']] ?? null;
        if ($known === null || $known['mls_signature_public'] !== $d['mls_signature_public']) {
            return null;
        }
        $address = $known['address'];

        return [
            'id' => $address . '/' . $d['device_id'],
            'user_id' => $address,
            'address' => $address,
            'device_id' => $d['device_id'],
            'label' => is_string($d['label'] ?? null) ? $d['label'] : '',
            'mls_signature_public' => $d['mls_signature_public'],
            'key_package' => is_string($d['key_package'] ?? null) ? $d['key_package'] : null,
            'remote' => true,
        ];
    }

    /**
     * Keys under which welcomes may be addressed to remote devices: `address/device_id`
     * for every device the lookups vouched for.
     *
     * @param list<array{address: string, devices: list<array<string, mixed>>}> $members
     * @return array<string, string> key => address
     */
    public static function welcomeKeys(array $members): array
    {
        $keys = [];
        foreach ($members as $m) {
            foreach ($m['devices'] as $d) {
                $keys[$m['address'] . '/' . $d['device_id']] = $m['address'];
            }
        }

        return $keys;
    }

    /**
     * Group remote welcome keys per address.
     *
     * @param array<string, string> $welcomes address/device_id => raw welcome
     * @return array<string, list<string>> address => device ids
     */
    public static function devicesByAddress(array $welcomes): array
    {
        $out = [];
        foreach (array_keys($welcomes) as $key) {
            [$address, $deviceId] = explode('/', (string) $key, 2) + [1 => ''];
            $out[$address][] = $deviceId;
        }

        return $out;
    }

    // Origin side: a conversation hosted here.

    /**
     * Record the remote members of a new conversation and queue the announcement for
     * their servers. Runs inside the creator's transaction.
     *
     * @param list<array{address: string, host: string, username: string, display_name: string, box_public: string, sign_public: string, devices: list<array<string, mixed>>}> $remote
     * @param array<string, string> $remoteWelcomes address/device_id => raw welcome
     * @param array<string, mixed> $commit the stored founding commit row
     * @param ?string $conversationUid the uid the creator bound the group to, if any
     */
    public function announce(int $conversationId, string $kind, ?string $title, string $groupId, int $creatorId, array $remote, array $remoteWelcomes, array $commit, ?string $conversationUid = null): void
    {
        $this->conversations->addRemoteMembers($conversationId, $remote, 1, true);
        foreach (self::devicesByAddress($remoteWelcomes) as $address => $deviceIds) {
            $this->conversations->addRemoteDevices($conversationId, $address, $deviceIds, 1);
        }
        $creator = $this->users->findById($creatorId) ?? throw new HttpError(401, 'Unknown user.');
        $body = [
            'origin_id' => $conversationId,
            'kind' => $kind,
            'title' => $title,
            'group_id' => $groupId,
            'conversation_uid' => $conversationUid,
            'epoch' => 1,
            'created_by' => $this->addressOf($creator['username']),
            'members' => $this->snapshot($conversationId),
            'commit' => ['id' => (int) $commit['id'], 'blob' => base64_encode($commit['ciphertext'])],
        ];
        foreach ($this->conversations->remoteHosts($conversationId) as $host) {
            $this->outbox->enqueue($this->host(), $host, "c:{$conversationId}", '/api/federation/conversations', $body + ['welcomes' => self::welcomesFor($host, $remoteWelcomes)]);
        }
    }

    /**
     * Membership changes a local member commits at the origin: resolve added addresses
     * and pick out the removed ones that are remote.
     *
     * @param list<string> $addAddresses
     * @param list<string> $removeAddresses
     * @return array{added: list<array{address: string, host: string, username: string, display_name: string, box_public: string, sign_public: string, devices: list<array<string, mixed>>}>, removed: list<string>, notify: list<string>}
     */
    public function prepareMembership(int $conversationId, array $addAddresses, array $removeAddresses): array
    {
        $current = [];
        foreach ($this->conversations->remoteMembers($conversationId) as $m) {
            $current[$m['address']] = $m;
        }
        $added = [];
        foreach ($addAddresses === [] ? [] : $this->resolve($addAddresses) as $m) {
            if (!isset($current[$m['address']])) {
                $added[] = $m;
            }
        }
        $removed = [];
        $notify = [];
        foreach ($removeAddresses as $address) {
            if (isset($current[$address])) {
                $removed[] = $address;
                $notify[] = $current[$address]['host'];
            }
        }

        return ['added' => $added, 'removed' => $removed, 'notify' => array_values(array_unique($notify))];
    }

    /**
     * Remote devices a commit at the origin may drop: revoked ones, and every device of
     * a remote member the same commit removes.
     *
     * @param list<string> $keys address/device_id
     * @param list<string> $removedAddresses
     * @return list<array{address: string, device_id: string}>
     */
    public function droppableRemote(int $conversationId, array $keys, array $removedAddresses): array
    {
        $inTree = [];
        foreach ($this->conversations->remoteDevices($conversationId) as $d) {
            $inTree[$d['address'] . '/' . $d['device_id']] = $d;
        }
        $out = [];
        foreach ($keys as $key) {
            $d = $inTree[$key] ?? throw new HttpError(422, 'That device is not in this group.');
            if (!$d['revoked'] && !in_array($d['address'], $removedAddresses, true)) {
                throw new HttpError(422, 'Only revoked devices, or devices of people being removed, can be dropped.');
            }
            $out[] = ['address' => $d['address'], 'device_id' => $d['device_id']];
        }

        return $out;
    }

    /**
     * Queue a stored row for every mirror except the one it came from.
     *
     * @param array<string, mixed> $row the stored message row
     * @param array{new_epoch?: int, added?: list<array{address: string, display_name: string, box_public: string, sign_public: string}>, removed?: list<string>, added_devices?: list<array{address: string, device_id: string}>, removed_devices?: list<array{address: string, device_id: string}>, welcomes?: array<string, string>, notify?: list<string>} $extra
     */
    public function fanOut(int $conversationId, array $row, array $extra = [], ?string $exceptHost = null): void
    {
        $hosts = [...$this->conversations->remoteHosts($conversationId), ...($extra['notify'] ?? [])];
        $welcomes = $extra['welcomes'] ?? [];
        unset($extra['welcomes'], $extra['notify']);
        if (isset($extra['added'])) {
            $extra['added'] = array_map(fn (array $m) => $this->wireMember($m, self::devicesByAddress($welcomes)[$m['address']] ?? []), $extra['added']);
        }
        $sender = isset($row['sender_id']) ? $this->users->findById((int) $row['sender_id']) : null;
        $body = [
            'id' => (int) $row['id'],
            'kind' => (string) $row['kind'],
            'epoch' => (int) $row['epoch'],
            'sender' => $sender !== null ? $this->addressOf($sender['username']) : ($row['sender_address'] ?? null),
            'blob' => base64_encode($row['ciphertext']),
            'tag' => isset($row['sealed_tag']) ? base64_encode($row['sealed_tag']) : null,
        ] + $extra;
        foreach (array_values(array_unique($hosts)) as $host) {
            if ($host !== $exceptHost) {
                $this->outbox->enqueue($this->host(), $host, "c:{$conversationId}", "/api/federation/conversations/{$conversationId}/events", $body + ['welcomes' => self::welcomesFor($host, $welcomes)]);
            }
        }
    }

    /** Tell every mirror a sealed-sender delivery key was registered for an epoch. */
    public function fanOutDeliveryKey(int $conversationId, int $epoch, string $key, ?string $exceptHost = null): void
    {
        foreach ($this->conversations->remoteHosts($conversationId) as $host) {
            if ($host !== $exceptHost) {
                $this->outbox->enqueue($this->host(), $host, "c:{$conversationId}", "/api/federation/conversations/{$conversationId}/events", ['kind' => 'delivery-key', 'epoch' => $epoch, 'key' => base64_encode($key)]);
            }
        }
    }

    /**
     * A device of one of this server's users was revoked. A mirror tells the origin, an
     * origin tells every mirror.
     *
     * @param list<int> $conversationIds the MLS conversations the device sat in
     */
    public function deviceRevoked(string $username, string $deviceId, array $conversationIds): void
    {
        if (!$this->enabled()) {
            return;
        }
        $body = ['kind' => 'device-revoked', 'address' => $this->addressOf($username), 'device_id' => $deviceId];
        foreach ($conversationIds as $conversationId) {
            $conversation = $this->conversations->find($conversationId);
            if ($conversation === null) {
                continue;
            }
            if ($conversation['origin_host'] !== null) {
                $this->outbox->enqueue($this->host(), (string) $conversation['origin_host'], "c:{$conversation['origin_id']}", "/api/federation/conversations/{$conversation['origin_id']}/messages", $body);
                continue;
            }
            foreach ($this->conversations->remoteHosts($conversationId) as $host) {
                $this->outbox->enqueue($this->host(), $host, "c:{$conversationId}", "/api/federation/conversations/{$conversationId}/events", $body);
            }
        }
    }

    // Mirror side: a local member acts in a conversation another server hosts.

    /**
     * Forward a local member's action to the origin and return its answer.
     *
     * @param array<string, mixed> $conversation the mirror row
     * @param array<string, mixed> $body
     * @return array<string, mixed>
     */
    public function forward(array $conversation, array $body): array
    {
        $host = (string) $conversation['origin_host'];
        $path = "/api/federation/conversations/{$conversation['origin_id']}/messages";
        try {
            $res = $this->federation->post($host, $path, $body);
        } catch (FederationException $e) {
            throw new HttpError(502, "{$host}, which hosts this conversation, could not be reached: {$e->getMessage()}");
        }
        $data = json_decode($res['body'], true);
        if ($res['status'] >= 400) {
            $message = is_array($data) && is_string($data['error'] ?? null) ? $data['error'] : "HTTP {$res['status']}";
            throw new HttpError(in_array($res['status'], [403, 404, 409, 422], true) ? $res['status'] : 502, "{$host}: {$message}");
        }
        if (!is_array($data)) {
            throw new HttpError(502, "{$host} answered with a malformed body.");
        }

        return $data;
    }

    /**
     * Mirror-side validation of devices a local member's commit drops: stale local
     * devices (by row id) and revoked remote ones (by address/device_id).
     *
     * @param list<int|string> $refs
     * @return array{local: list<int>, remote: list<array{address: string, device_id: string}>, wire: list<array{address: string, device_id: string}>}
     */
    public function mirrorDrops(int $conversationId, array $refs): array
    {
        $stale = [];
        foreach ($this->conversations->staleDevices($conversationId) as $d) {
            $stale[(int) $d['id']] = $d;
        }
        $revoked = [];
        foreach ($this->conversations->remoteDevices($conversationId) as $d) {
            if ($d['revoked']) {
                $revoked[$d['address'] . '/' . $d['device_id']] = $d;
            }
        }
        $out = ['local' => [], 'remote' => [], 'wire' => []];
        foreach ($refs as $ref) {
            if (is_int($ref) && isset($stale[$ref])) {
                $out['local'][] = $ref;
                $out['wire'][] = ['address' => $this->addressOf((string) $stale[$ref]['username']), 'device_id' => (string) $stale[$ref]['device_id']];
            } elseif (is_string($ref) && isset($revoked[$ref])) {
                $d = ['address' => $revoked[$ref]['address'], 'device_id' => $revoked[$ref]['device_id']];
                $out['remote'][] = $d;
                $out['wire'][] = $d;
            } else {
                throw new HttpError(422, 'In a conversation hosted on another server, a commit may only drop revoked or departed devices.');
            }
        }

        return $out;
    }

    // Inbound: requests from pinned peers, already authenticated by Federation.

    /**
     * Another server claims key packages for our users on behalf of its member.
     *
     * @param list<string> $usernames
     * @return array{devices: list<array<string, mixed>>}
     */
    public function receiveKeyPackageClaim(string $host, array $usernames): array
    {
        $names = [];
        foreach ($this->users->findManyByUsername(array_map(static fn ($u) => strtolower(trim($u)), array_slice($usernames, 0, 50))) as $u) {
            $names[(int) $u['id']] = (string) $u['username'];
        }
        $this->claims?->remote($host, array_map(static fn (int $id): string => "u{$id}", array_keys($names)));
        $devices = $names === [] ? [] : $this->devices->forUsers(array_keys($names));
        $claimed = $this->devices->claimKeyPackages(array_column($devices, 'id'), null);
        $out = [];
        foreach ($devices as $d) {
            $out[] = [
                'username' => $names[(int) $d['user_id']],
                'device_id' => $d['device_id'],
                'label' => $d['label'],
                'mls_signature_public' => $d['mls_signature_public'],
                'key_package' => isset($claimed[$d['id']]) ? base64_encode($claimed[$d['id']]) : null,
            ];
        }

        return ['devices' => $out];
    }

    /**
     * The origin announces a conversation with members here. Idempotent on origin id.
     *
     * @param array<string, mixed> $body
     * @return array{id: int}
     */
    public function receiveConversation(string $host, array $body): array
    {
        $announced = self::parseAnnouncement($body);
        if (($existing = $this->conversations->findByOrigin($host, $announced['origin_id'])) !== null) {
            return ['id' => $existing];
        }
        $members = $this->parseMembers($announced['members']);
        if ($members['local'] === []) {
            throw new HttpError(422, 'None of those members live on this server.');
        }
        if (!in_array($host, array_column($members['remote'], 'host'), true)) {
            throw new HttpError(403, 'The announcing server has no member in this conversation.');
        }
        $blob = self::blob($announced['commit']['blob'] ?? null, 'commit');
        $localIds = array_keys($members['local']);
        $id = $this->conversations->transaction(function () use ($host, $announced, $members, $localIds, $blob, $body): int {
            $epoch = $announced['epoch'];
            $id = $this->conversations->createMls($announced['kind'], $announced['title'], $localIds[0], $localIds, $announced['group_id'], $host, $announced['origin_id'], $epoch, $announced['conversation_uid']);
            $this->addRemote($id, $members['remote'], $epoch);
            // Founding commits are made before anyone else exists: stored, never replayed.
            $this->messages->createFederated($id, $epoch - 1, 'commit', $blob, null, null, $announced['created_by'], (int) ($announced['commit']['id'] ?? 0) ?: null);
            $this->storeWelcomes($id, $epoch, $body['welcomes'] ?? []);

            return $id;
        });
        $this->events->publish($localIds, 'conversation.created', ['conversation_id' => $id]);
        $this->events->publish($localIds, 'mls.welcome', ['conversation_id' => $id]);

        return ['id' => $id];
    }

    /**
     * The fields of a conversation announcement that need no lookup. Members and the
     * founding commit stay raw: they are checked only for a conversation not seen yet.
     *
     * @param array<string, mixed> $body
     * @return array{origin_id: int, group_id: string, kind: 'direct'|'group', epoch: int, members: array<mixed>, commit: array<mixed>, conversation_uid: ?string, title: ?string, created_by: ?string}
     */
    private static function parseAnnouncement(array $body): array
    {
        $originId = (int) ($body['origin_id'] ?? 0);
        $groupId = is_string($body['group_id'] ?? null) ? $body['group_id'] : '';
        $members = $body['members'] ?? null;
        $commit = $body['commit'] ?? null;
        if ($originId < 1 || preg_match('/^[0-9a-f]{32}$/', $groupId) !== 1 || !is_array($members) || !is_array($commit)) {
            throw new HttpError(422, 'Malformed conversation announcement.');
        }

        return [
            'origin_id' => $originId,
            'group_id' => $groupId,
            'kind' => ($body['kind'] ?? '') === 'group' ? 'group' : 'direct',
            'epoch' => max(1, (int) ($body['epoch'] ?? 1)),
            'members' => $members,
            'commit' => $commit,
            // Servers from before the binding send no uid: their clients make unbound groups.
            'conversation_uid' => ConversationUid::parse($body['conversation_uid'] ?? null),
            'title' => is_string($body['title'] ?? null) ? mb_substr($body['title'], 0, 64) : null,
            'created_by' => is_string($body['created_by'] ?? null) ? strtolower($body['created_by']) : null,
        ];
    }

    /**
     * The origin delivers a row, a commit, a delivery key or a revocation to this mirror.
     *
     * @param array<string, mixed> $body
     * @return array{ok: true}
     */
    public function receiveEvent(string $host, int $originId, array $body): array
    {
        $id = $this->conversations->findByOrigin($host, $originId) ?? throw new HttpError(404, 'No mirror of that conversation here.');
        $conversation = $this->conversations->find($id) ?? throw new HttpError(404, 'No mirror of that conversation here.');

        switch ((string) ($body['kind'] ?? '')) {
            case 'delivery-key':
                $this->applyDeliveryKey($id, (int) ($body['epoch'] ?? 0), self::deliveryKeyBytes($body['key'] ?? null));
                break;

            case 'device-revoked':
                $this->applyRevocation($host, $body, false);
                break;

            case 'message':
                $this->applyMessage($id, $conversation, $body);
                break;

            case 'commit':
                $this->applyCommit($id, $conversation, $body);
                break;

            default:
                throw new HttpError(422, 'Unknown event kind.');
        }

        return ['ok' => true];
    }

    /**
     * A mirror forwards one of its members' actions to this origin.
     *
     * @param array<string, mixed> $body
     * @return array<string, mixed>
     */
    public function receiveForward(string $host, int $conversationId, array $body): array
    {
        $conversation = $this->conversations->find($conversationId);
        if ($conversation === null || $conversation['origin_host'] !== null || ($conversation['protocol'] ?? 'v3') !== 'mls'
            || !in_array($host, $this->conversations->remoteHosts($conversationId), true)) {
            throw new HttpError(404, 'Conversation not found.');
        }
        $epoch = (int) ($body['epoch'] ?? -1);
        $current = (int) $conversation['current_epoch'];

        return match ((string) ($body['kind'] ?? '')) {
            'delivery-key' => $this->forwardedDeliveryKey($host, $conversationId, $epoch, $current, $body),
            'device-revoked' => $this->forwardedRevocation($host, $body),
            'message' => $this->forwardedMessage($host, $conversationId, $conversation, $epoch, $current, $body),
            'commit' => $this->forwardedCommit($host, $conversationId, $epoch, $body),
            default => throw new HttpError(422, 'Unknown message kind.'),
        };
    }

    /**
     * @param array<string, mixed> $body
     * @return array{epoch: int, sealed: true}
     */
    private function forwardedDeliveryKey(string $host, int $conversationId, int $epoch, int $current, array $body): array
    {
        if ($epoch !== $current) {
            throw new HttpError(409, 'The group moved to a new epoch. Process pending commits and try again.');
        }
        // A peer speaks for all its members in the group, any of whom may be
        // wrong, so it may add two new candidates per epoch.
        $raw = self::deliveryKeyBytes($body['key'] ?? null);
        $held = in_array($raw, $this->conversations->deliveryKeys($conversationId, $epoch), true);
        $charge = "dk:h{$host}:{$conversationId}:{$epoch}";
        // Reserved before the key is stored, so overlapping forwards cannot exceed two.
        if (!$held && $this->limiter !== null && !$this->limiter->reserve($charge, 2, DeliveryService::DELIVERY_KEY_WINDOW)) {
            throw new HttpError(409, 'Your server already registered two delivery keys for this epoch.');
        }
        try {
            $this->applyDeliveryKey($conversationId, $epoch, $raw);
        } catch (\Throwable $e) {
            if (!$held) {
                $this->limiter?->release($charge);
            }
            throw $e;
        }
        if (!$held) {
            $this->fanOutDeliveryKey($conversationId, $epoch, $raw, $host);
        }

        return ['epoch' => $epoch, 'sealed' => true];
    }

    /**
     * @param array<string, mixed> $body
     * @return array{ok: true}
     */
    private function forwardedRevocation(string $host, array $body): array
    {
        $this->applyRevocation($host, $body, true);

        return ['ok' => true];
    }

    /**
     * @param array<string, mixed> $conversation
     * @param array<string, mixed> $body
     * @return array{message: array<string, mixed>}
     */
    private function forwardedMessage(string $host, int $conversationId, array $conversation, int $epoch, int $current, array $body): array
    {
        if ($epoch !== $current) {
            throw new HttpError(409, 'The group moved to a new epoch. Process pending commits and try again.');
        }
        if ((int) $conversation['rotation_required'] === 1) {
            throw new HttpError(409, 'A revoked or departed device is still in the group: remove it with a commit before sending.');
        }
        // A sealed post names nobody: the mirror checked its tag against the
        // delivery key and vouches only that it came from one of its members.
        $sender = ($body['sealed'] ?? false) === true ? null : $this->remoteMember($conversationId, $body['sender'] ?? null, $host);
        $tag = $sender === null ? $this->verifiedForwardedTag($conversationId, $epoch, $body) : null;
        // Every message goes on to all other mirrors, so each peer gets the
        // group's local sealed budget for itself: one peer cannot flood the
        // others, nor use up what this server's own members may send.
        if ($this->limiter !== null && !$this->limiter->attempt("fwd:{$host}:{$conversationId}", DeliveryService::SEALED_PER_GROUP, DeliveryService::SEALED_WINDOW)) {
            throw new HttpError(429, "{$host} is forwarding messages to this group too quickly.");
        }
        try {
            $row = $this->messages->createFederated($conversationId, $epoch, 'message', self::blob($body['blob'] ?? null, 'message'), null, null, $sender['address'] ?? null, null, $tag);
        } catch (\PDOException $e) {
            if ((string) $e->getCode() === '23000') {
                throw new HttpError(409, 'That message was already delivered.');
            }
            throw $e;
        }
        $envelope = MessageRepository::envelope($row);
        $this->events->publish($this->conversations->memberIds($conversationId), 'message.created', ['message' => $envelope]);
        $this->fanOut($conversationId, $row, [], $host);

        return ['message' => $envelope];
    }

    /**
     * The delivery tag of a sealed forwarded message, checked here too.
     *
     * @param array<string, mixed> $body
     */
    private function verifiedForwardedTag(int $conversationId, int $epoch, array $body): string
    {
        $tag = is_string($body['tag'] ?? null) ? base64_decode($body['tag'], true) : false;
        if ($tag === false || strlen($tag) !== SODIUM_CRYPTO_AUTH_BYTES) {
            throw new HttpError(422, 'A sealed message carries its delivery tag.');
        }
        // The browser bound the tag to the mirror's id for the conversation.
        // The origin holds the same delivery key, so it checks the tag too
        // instead of taking the mirror's word for it.
        $blobB64 = is_string($body['blob'] ?? null) ? $body['blob'] : '';
        if (!DeliveryService::tagVerifies($tag, DeliveryService::sealedMessage((int) ($body['mirror_id'] ?? 0), $epoch, $blobB64), $this->conversations->deliveryKeys($conversationId, $epoch))) {
            throw new HttpError(403, 'The delivery tag does not match this group and epoch.');
        }

        return $tag;
    }

    /**
     * @param array<string, mixed> $body
     * @return array{message: array<string, mixed>, epoch: int}
     */
    private function forwardedCommit(string $host, int $conversationId, int $epoch, array $body): array
    {
        $sender = $this->remoteMember($conversationId, $body['sender'] ?? null, $host);
        $blob = self::blob($body['blob'] ?? null, 'commit');
        $drop = $this->originDrops($conversationId, self::arrayField($body, 'removed_devices'));
        $added = $this->ownDevices($sender['address'], self::arrayField($body, 'added_devices'));
        try {
            [$newEpoch, $row] = $this->conversations->transaction(function () use ($conversationId, $epoch, $blob, $sender, $drop, $added): array {
                $newEpoch = $this->conversations->advanceMlsEpoch($conversationId, $epoch, [], []);
                $this->conversations->removeRemoteDevices($conversationId, $drop['remote'], $newEpoch);
                $this->conversations->removeDevices($conversationId, $drop['local'], $newEpoch);
                $this->conversations->addRemoteDevices($conversationId, $sender['address'], $added, $newEpoch);
                $row = $this->messages->createFederated($conversationId, $epoch, 'commit', $blob, null, null, $sender['address'], null);
                $this->conversations->setRotationRequired($conversationId, $this->blocked($conversationId));

                return [$newEpoch, $row];
            });
        } catch (\DomainException $e) {
            throw new HttpError(409, $e->getMessage());
        }
        $envelope = MessageRepository::envelope($row);
        $members = $this->conversations->memberIds($conversationId);
        $this->events->publish($members, 'message.created', ['message' => $envelope]);
        $this->events->publish($members, 'conversation.updated', ['conversation_id' => $conversationId, 'epoch' => $newEpoch]);
        $this->fanOut($conversationId, $row, [
            'new_epoch' => $newEpoch,
            'removed_devices' => $drop['wire'],
            'added_devices' => array_map(static fn (string $d) => ['address' => $sender['address'], 'device_id' => $d], $added),
        ], $host);

        return ['message' => $envelope, 'epoch' => $newEpoch];
    }

    /**
     * Prove keys this mirror was told about against the members' own logs. Runs when
     * a local member opens the conversation; a mismatch leaves the member unverified,
     * which the browser shows.
     */
    public function verifyPending(int $conversationId): void
    {
        if (!$this->enabled()) {
            return;
        }
        foreach ($this->conversations->remoteMembers($conversationId) as $m) {
            // A server that is down or misbehaving is asked again at most once a minute.
            if ($m['verified'] || ($m['verify_attempted_at'] !== null && strtotime($m['verify_attempted_at'] . ' UTC') > time() - 60)) {
                continue;
            }
            try {
                $found = $this->federation->lookup($m['address']);
            } catch (FederationException $e) {
                $this->conversations->markRemoteUnverified($conversationId, $m['address'], $e->getMessage());
                continue;
            }
            if ($found['user']['box_public'] === $m['box_public'] && $found['user']['sign_public'] === $m['sign_public']) {
                $this->conversations->markRemoteVerified($conversationId, $m['address']);
            } else {
                // The origin told us keys the member's own log does not hold. The browser
                // shows the member as unproven and with this reason; it never uses the
                // origin's keys as if they were checked.
                $this->conversations->markRemoteUnverified($conversationId, $m['address'], "The keys this conversation was announced with do not match what {$m['host']}'s log holds for {$m['address']}.");
            }
        }
    }

    /** Best effort, right after a request queued something; the worker retries the rest. */
    public function flush(): void
    {
        $this->delivery->flush();
    }

    /** Whether sending stays blocked: a stale local or a revoked remote device is in the tree. */
    public function blocked(int $conversationId): bool
    {
        if ($this->conversations->staleDevices($conversationId) !== []) {
            return true;
        }
        foreach ($this->conversations->remoteDevices($conversationId) as $d) {
            if ($d['revoked']) {
                return true;
            }
        }

        return false;
    }

    // Applying the origin's events to a mirror.

    /**
     * A message the origin accepted, mirrored here. Idempotent on the origin's message id.
     *
     * @param array<string, mixed> $conversation
     * @param array<string, mixed> $body
     */
    private function applyMessage(int $id, array $conversation, array $body): void
    {
        $originMessageId = (int) ($body['id'] ?? 0);
        if ($originMessageId < 1) {
            throw new HttpError(422, 'Malformed message.');
        }
        if ($this->messages->findByOrigin($id, $originMessageId) !== null) {
            return;
        }
        $epoch = (int) ($body['epoch'] ?? -1);
        if ($epoch > (int) $conversation['current_epoch']) {
            // A commit this mirror has not seen yet: the outbox will try again.
            throw new HttpError(409, 'This mirror has not reached that epoch yet.');
        }
        $sender = $this->senderOf($body['sender'] ?? null);
        $tag = is_string($body['tag'] ?? null) ? base64_decode($body['tag'], true) : null;
        $row = $this->messages->createFederated($id, $epoch, 'message', self::blob($body['blob'] ?? null, 'message'), $sender['id'], null, $sender['address'], $originMessageId, $tag === false ? null : $tag);
        $this->events->publish($this->conversations->memberIds($id), 'message.created', ['message' => MessageRepository::envelope($row)]);
    }

    /**
     * @param array<string, mixed> $conversation
     * @param array<string, mixed> $body
     */
    private function applyCommit(int $id, array $conversation, array $body): void
    {
        $originMessageId = (int) ($body['id'] ?? 0);
        if ($originMessageId < 1) {
            throw new HttpError(422, 'Malformed commit.');
        }
        if ($this->messages->findByOrigin($id, $originMessageId) !== null) {
            return;
        }
        $epoch = (int) ($body['epoch'] ?? -1);
        $newEpoch = (int) ($body['new_epoch'] ?? 0);
        if ($newEpoch !== $epoch + 1) {
            throw new HttpError(422, 'Malformed commit.');
        }
        if ($epoch !== (int) $conversation['current_epoch']) {
            throw new HttpError(409, 'This mirror is at a different epoch.');
        }
        $added = $this->parseMembers(self::arrayField($body, 'added'));
        [$removeIds, $removeRemote] = $this->splitRemovedMembers(self::arrayField($body, 'removed'));
        [$dropLocal, $dropRemote] = $this->splitRemovedDevices(self::arrayField($body, 'removed_devices'));
        $addedDevices = $this->remoteAddedDevices(self::arrayField($body, 'added_devices'));
        $sender = $this->senderOf($body['sender'] ?? null);
        $blob = self::blob($body['blob'] ?? null, 'commit');
        $addIds = array_keys($added['local']);
        $before = $this->conversations->memberIds($id);
        try {
            $row = $this->conversations->transaction(function () use ($id, $epoch, $newEpoch, $addIds, $removeIds, $added, $removeRemote, $dropLocal, $dropRemote, $addedDevices, $blob, $sender, $originMessageId, $body): array {
                if ($this->conversations->advanceMlsEpoch($id, $epoch, $addIds, $removeIds) !== $newEpoch) {
                    throw new \DomainException('Epoch mismatch.');
                }
                $this->addRemote($id, $added['remote'], $newEpoch);
                $this->conversations->removeRemoteMembers($id, $removeRemote, $newEpoch);
                $this->conversations->removeDevices($id, $dropLocal, $newEpoch);
                $this->conversations->removeRemoteDevices($id, $dropRemote, $newEpoch);
                foreach ($addedDevices as $address => $deviceIds) {
                    $this->conversations->addRemoteDevices($id, $address, $deviceIds, $newEpoch);
                }
                $row = $this->messages->createFederated($id, $epoch, 'commit', $blob, $sender['id'], null, $sender['address'], $originMessageId);
                $this->storeWelcomes($id, $newEpoch, $body['welcomes'] ?? []);
                $this->conversations->setRotationRequired($id, $this->blocked($id));

                return $row;
            });
        } catch (\DomainException $e) {
            throw new HttpError(409, $e->getMessage());
        }
        $this->publishMirroredCommit($id, $newEpoch, $row, $before, $addIds, $removeIds);
    }

    /**
     * Removed addresses from a commit the origin sent, split into local user ids and
     * lowercased remote addresses.
     *
     * @param array<mixed> $removed
     * @return array{0: list<int>, 1: list<string>}
     */
    private function splitRemovedMembers(array $removed): array
    {
        $localIds = [];
        $remote = [];
        foreach ($removed as $address) {
            if (!is_string($address)) {
                continue;
            }
            $local = $this->localIdOf($address);
            if ($local !== null) {
                $localIds[] = $local;
            } else {
                $remote[] = strtolower($address);
            }
        }

        return [$localIds, $remote];
    }

    /**
     * Devices a commit from the origin drops: row ids of local devices this server knows,
     * and remote devices as {address, device_id}.
     *
     * @param array<mixed> $removedDevices
     * @return array{0: list<int>, 1: list<array{address: string, device_id: string}>}
     */
    private function splitRemovedDevices(array $removedDevices): array
    {
        $local = [];
        $remote = [];
        foreach ($removedDevices as $d) {
            if (!is_array($d) || !is_string($d['address'] ?? null) || !is_string($d['device_id'] ?? null)) {
                continue;
            }
            $owner = $this->localIdOf($d['address']);
            if ($owner === null) {
                $remote[] = ['address' => strtolower($d['address']), 'device_id' => $d['device_id']];
            } elseif (($row = $this->devices->rowIdOf($owner, $d['device_id'])) !== null) {
                $local[] = $row;
            }
        }

        return [$local, $remote];
    }

    /**
     * Remote devices a commit from the origin adds, by address. Local devices join the
     * tree through their welcomes instead.
     *
     * @param array<mixed> $addedDevices
     * @return array<string, list<string>>
     */
    private function remoteAddedDevices(array $addedDevices): array
    {
        $out = [];
        foreach ($addedDevices as $d) {
            if (is_array($d) && is_string($d['address'] ?? null) && is_string($d['device_id'] ?? null) && $this->localIdOf($d['address']) === null) {
                $out[strtolower($d['address'])][] = $d['device_id'];
            }
        }

        return $out;
    }

    /**
     * @param array<string, mixed> $row
     * @param list<int> $before members before the commit
     * @param list<int> $addIds
     * @param list<int> $removeIds
     */
    private function publishMirroredCommit(int $id, int $newEpoch, array $row, array $before, array $addIds, array $removeIds): void
    {
        $everyone = array_values(array_unique([...$before, ...$addIds]));
        $this->events->publish($everyone, 'message.created', ['message' => MessageRepository::envelope($row)]);
        $this->events->publish($everyone, 'conversation.updated', ['conversation_id' => $id, 'epoch' => $newEpoch]);
        if ($addIds !== []) {
            $this->events->publish($addIds, 'conversation.created', ['conversation_id' => $id]);
            $this->events->publish($addIds, 'mls.welcome', ['conversation_id' => $id]);
        }
        foreach ($removeIds as $removed) {
            $this->events->publish([$removed], 'conversation.left', ['conversation_id' => $id]);
        }
    }

    private static function deliveryKeyBytes(mixed $key): string
    {
        $raw = is_string($key) ? base64_decode($key, true) : false;
        if ($raw === false || strlen($raw) !== SODIUM_CRYPTO_AUTH_KEYBYTES) {
            throw new HttpError(422, 'Malformed delivery key.');
        }

        return $raw;
    }

    private function applyDeliveryKey(int $conversationId, int $epoch, string $raw): void
    {
        if (!$this->conversations->addDeliveryKey($conversationId, $epoch, $raw, DeliveryService::MAX_DELIVERY_KEYS)) {
            throw new HttpError(409, 'This epoch already holds as many delivery keys as it can.');
        }
    }

    /**
     * Only a device's home server may report it revoked. At the origin the news goes on
     * to the other mirrors.
     *
     * @param array<string, mixed> $body
     */
    private function applyRevocation(string $host, array $body, bool $atOrigin): void
    {
        $address = is_string($body['address'] ?? null) ? strtolower($body['address']) : '';
        $deviceId = is_string($body['device_id'] ?? null) ? $body['device_id'] : '';
        if (preg_match('/^[0-9a-f]{32}$/', $deviceId) !== 1) {
            throw new HttpError(422, 'Malformed revocation.');
        }
        try {
            [, $home] = Federation::splitAddress($address);
        } catch (FederationException) {
            throw new HttpError(422, 'Malformed revocation.');
        }
        if ($atOrigin && $home !== $host) {
            throw new HttpError(403, 'Only the home server of a device can report it revoked.');
        }
        // At the origin the report came from the device's home server and applies wherever
        // the device sits. At a mirror it came from an origin, which speaks only for the
        // conversations it hosts.
        foreach ($this->conversations->markRemoteDeviceRevoked($address, $deviceId, $atOrigin ? null : $host) as $conversationId) {
            $this->conversations->setRotationRequired($conversationId, true);
            $this->events->publish($this->conversations->memberIds($conversationId), 'conversation.updated', ['conversation_id' => $conversationId]);
            $conversation = $this->conversations->find($conversationId);
            if ($atOrigin && $conversation !== null && $conversation['origin_host'] === null) {
                foreach ($this->conversations->remoteHosts($conversationId) as $other) {
                    if ($other !== $host) {
                        $this->outbox->enqueue($this->host(), $other, "c:{$conversationId}", "/api/federation/conversations/{$conversationId}/events", ['kind' => 'device-revoked', 'address' => $address, 'device_id' => $deviceId]);
                    }
                }
            }
        }
    }

    /**
     * Origin-side check of devices a mirror's commit drops: revoked remote devices, or
     * stale devices of our own users.
     *
     * @param array<mixed> $requested [{address, device_id}], straight from the wire
     * @return array{remote: list<array{address: string, device_id: string}>, local: list<int>, wire: list<array{address: string, device_id: string}>}
     */
    private function originDrops(int $conversationId, array $requested): array
    {
        $revoked = [];
        foreach ($this->conversations->remoteDevices($conversationId) as $d) {
            if ($d['revoked']) {
                $revoked[$d['address'] . '/' . $d['device_id']] = true;
            }
        }
        $stale = [];
        foreach ($this->conversations->staleDevices($conversationId) as $d) {
            $stale[$this->addressOf((string) $d['username']) . '/' . $d['device_id']] = (int) $d['id'];
        }
        $out = ['remote' => [], 'local' => [], 'wire' => []];
        foreach ($requested as $r) {
            if (!is_array($r) || !is_string($r['address'] ?? null) || !is_string($r['device_id'] ?? null)) {
                throw new HttpError(422, 'Malformed device reference.');
            }
            $d = ['address' => strtolower($r['address']), 'device_id' => $r['device_id']];
            $key = $d['address'] . '/' . $d['device_id'];
            if (isset($revoked[$key])) {
                $out['remote'][] = $d;
            } elseif (isset($stale[$key])) {
                $out['local'][] = $stale[$key];
            } else {
                throw new HttpError(422, 'Only revoked or departed devices may be removed from another server.');
            }
            $out['wire'][] = $d;
        }

        return $out;
    }

    /**
     * Devices a mirror's member says they added to the tree: only their own, by id.
     *
     * @param array<mixed> $requested [{address, device_id}]
     * @return list<string>
     */
    private function ownDevices(string $address, array $requested): array
    {
        $out = [];
        foreach ($requested as $d) {
            if (!is_array($d) || ($d['address'] ?? null) !== $address || !is_string($d['device_id'] ?? null) || preg_match('/^[0-9a-f]{32}$/', $d['device_id']) !== 1) {
                throw new HttpError(422, 'A member can only bring their own devices into the group.');
            }
            $out[] = $d['device_id'];
        }

        return $out;
    }

    /**
     * Everyone in a conversation hosted here, as addresses with their devices in the tree.
     *
     * @return list<array<string, mixed>>
     */
    private function snapshot(int $conversationId): array
    {
        $local = [];
        foreach ($this->conversations->devicesIn($conversationId) as $d) {
            $local[(int) $d['user_id']][] = (string) $d['device_id'];
        }
        $remote = [];
        foreach ($this->conversations->remoteDevices($conversationId) as $d) {
            $remote[$d['address']][] = $d['device_id'];
        }
        $out = [];
        foreach ($this->conversations->members($conversationId) as $m) {
            $out[] = ['address' => $this->addressOf($m['username']), 'display_name' => $m['display_name'], 'box_public' => $m['box_public'], 'sign_public' => $m['sign_public'], 'devices' => $local[(int) $m['id']] ?? []];
        }
        foreach ($this->conversations->remoteMembers($conversationId) as $m) {
            $out[] = ['address' => $m['address'], 'display_name' => $m['display_name'], 'box_public' => $m['box_public'], 'sign_public' => $m['sign_public'], 'devices' => $remote[$m['address']] ?? []];
        }

        return $out;
    }

    /**
     * @param array{address: string, display_name: string, box_public: string, sign_public: string} $m raw keys
     * @param list<string> $devices
     * @return array<string, mixed>
     */
    private function wireMember(array $m, array $devices): array
    {
        return ['address' => $m['address'], 'display_name' => $m['display_name'], 'box_public' => base64_encode($m['box_public']), 'sign_public' => base64_encode($m['sign_public']), 'devices' => $devices];
    }

    /**
     * Wire-form members split for this server: local user ids, and the others with raw
     * keys. Keys of remote members are checked against their logs later (verifyPending).
     *
     * @param array<mixed> $members straight from the wire
     * @return array{local: array<int, true>, remote: list<array{address: string, host: string, username: string, display_name: string, box_public: string, sign_public: string, devices: list<string>}>}
     */
    private function parseMembers(array $members): array
    {
        $local = [];
        $remote = [];
        foreach ($members as $m) {
            if (!is_array($m) || !is_string($m['address'] ?? null)) {
                throw new HttpError(422, 'Malformed member.');
            }
            try {
                [$username, $host] = Federation::splitAddress($m['address']);
            } catch (FederationException $e) {
                throw new HttpError(422, $e->getMessage());
            }
            if ($host === $this->host()) {
                $user = $this->users->findByUsername($username);
                if ($user !== null) {
                    $local[(int) $user['id']] = true;
                }
                continue;
            }
            $remote[] = self::parseRemoteMember($m, $username, $host);
        }

        return ['local' => $local, 'remote' => $remote];
    }

    /**
     * @param array<mixed> $m a wire-form member living on $host
     * @return array{address: string, host: string, username: string, display_name: string, box_public: string, sign_public: string, devices: list<string>}
     */
    private static function parseRemoteMember(array $m, string $username, string $host): array
    {
        $box = is_string($m['box_public'] ?? null) ? base64_decode($m['box_public'], true) : false;
        $sign = is_string($m['sign_public'] ?? null) ? base64_decode($m['sign_public'], true) : false;
        if ($box === false || strlen($box) !== 32 || $sign === false || strlen($sign) !== 32) {
            throw new HttpError(422, 'Malformed member keys.');
        }

        return [
            'address' => "{$username}@{$host}",
            'host' => $host,
            'username' => $username,
            'display_name' => is_string($m['display_name'] ?? null) ? mb_substr($m['display_name'], 0, 48) : $username,
            'box_public' => $box,
            'sign_public' => $sign,
            'devices' => array_values(array_filter(self::arrayField($m, 'devices'), static fn ($d) => is_string($d) && preg_match('/^[0-9a-f]{32}$/', $d) === 1)),
        ];
    }

    /** @param list<array{address: string, host: string, username: string, display_name: string, box_public: string, sign_public: string, devices: list<string>}> $remote */
    private function addRemote(int $conversationId, array $remote, int $epoch): void
    {
        $this->conversations->addRemoteMembers($conversationId, $remote, $epoch, false);
        foreach ($remote as $m) {
            $this->conversations->addRemoteDevices($conversationId, $m['address'], $m['devices'], $epoch);
        }
    }

    /**
     * Welcomes keyed address/device_id, narrowed to one host and keyed by device id.
     *
     * @param array<string, string> $welcomes raw
     * @return array<string, string> base64
     */
    private static function welcomesFor(string $host, array $welcomes): array
    {
        $out = [];
        foreach ($welcomes as $key => $raw) {
            [$address, $deviceId] = explode('/', (string) $key, 2) + [1 => ''];
            if (str_ends_with($address, '@' . $host) && $deviceId !== '') {
                $out[$deviceId] = base64_encode($raw);
            }
        }

        return $out;
    }

    /** Store welcomes the origin sent for devices that live here and seat them in the tree. */
    private function storeWelcomes(int $conversationId, int $epoch, mixed $welcomes): void
    {
        if (!is_array($welcomes) || $welcomes === []) {
            return;
        }
        $members = $this->conversations->memberIds($conversationId);
        $rows = [];
        foreach ($welcomes as $deviceId => $b64) {
            $device = $this->devices->findByDeviceId((string) $deviceId);
            if ($device !== null && in_array((int) $device['user_id'], $members, true)) {
                $rows[(int) $device['id']] = self::blob($b64, 'welcome');
            }
        }
        if ($rows !== []) {
            $this->conversations->storeWelcomes($conversationId, $epoch, $rows);
            $this->conversations->addDevices($conversationId, array_keys($rows), $epoch);
        }
    }

    /** @return array{id: ?int, address: ?string} a wire sender as this server stores it */
    private function senderOf(mixed $sender): array
    {
        if (!is_string($sender) || $sender === '') {
            return ['id' => null, 'address' => null];
        }
        $local = $this->localIdOf($sender);

        return ['id' => $local, 'address' => $local === null ? strtolower($sender) : null];
    }

    private function localIdOf(string $address): ?int
    {
        try {
            [$username, $host] = Federation::splitAddress($address);
        } catch (FederationException) {
            return null;
        }
        if ($host !== $this->host()) {
            return null;
        }
        $user = $this->users->findByUsername($username);

        return $user === null ? null : (int) $user['id'];
    }

    /** @return array{address: string, host: string} */
    private function remoteMember(int $conversationId, mixed $address, string $fromHost): array
    {
        if (!is_string($address)) {
            throw new HttpError(422, 'Malformed sender.');
        }
        $address = strtolower($address);
        foreach ($this->conversations->remoteMembers($conversationId) as $m) {
            if ($m['address'] === $address) {
                if ($m['host'] !== $fromHost) {
                    throw new HttpError(403, 'A server may only speak for its own members.');
                }

                return ['address' => $m['address'], 'host' => $m['host']];
            }
        }
        throw new HttpError(403, "{$address} is not in this conversation.");
    }

    /**
     * @param array<string, mixed> $body
     * @return array<string, mixed>
     */
    private function call(string $host, string $path, array $body): array
    {
        try {
            $res = $this->federation->post($host, $path, $body);
        } catch (FederationException $e) {
            throw new HttpError(502, $e->getMessage());
        }
        $data = json_decode($res['body'], true);
        if ($res['status'] !== 200 || !is_array($data)) {
            throw new HttpError(502, "{$host} refused the request (HTTP {$res['status']}).");
        }

        return $data;
    }

    private static function blob(mixed $b64, string $what): string
    {
        $raw = is_string($b64) ? base64_decode($b64, true) : false;
        if ($raw === false || $raw === '' || strlen($raw) > DeliveryService::MAX_BLOB) {
            throw new HttpError(422, "Malformed {$what}.");
        }

        return $raw;
    }

    /**
     * @param array<mixed> $body
     * @return array<mixed> the field when it is an array, otherwise empty
     */
    private static function arrayField(array $body, string $key): array
    {
        return is_array($body[$key] ?? null) ? $body[$key] : [];
    }
}
