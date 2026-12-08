<?php

declare(strict_types=1);

namespace Deost\Ams\Mls;

use Deost\Ams\Chat\ChatService;
use Deost\Ams\Community\CommunityService;
use Deost\Ams\Federation\FederatedConversations;
use Deost\Ams\Http\HttpError;
use Deost\Ams\Realtime\EventBus;
use Deost\Ams\Repository\ConversationRepository;
use Deost\Ams\Repository\DeviceRepository;
use Deost\Ams\Repository\MessageRepository;
use Deost\Ams\Repository\UserRepository;
use Deost\Ams\Support\RateLimiter;
use Deost\Ams\Transparency\TransparencyLog;

/**
 * The MLS delivery service (RFC 9420 §2.4). The server's whole job here is to hand
 * out key packages, deliver Welcomes, and put commits in one agreed order. Every
 * blob it stores is opaque to it: it can read neither group secrets nor messages.
 *
 * Ordering: a commit for epoch N is accepted only when the conversation is at
 * epoch N, and advances it to N+1. Two clients that commit at once race on a
 * row lock; the loser gets a 409 and must process the winner's commit first.
 *
 * @phpstan-type CommitPlan array{added: list<array<string, mixed>>, add_ids: list<int>, remove_ids: list<int>, membership: array{added: list<array{address: string, host: string, username: string, display_name: string, box_public: string, sign_public: string, devices: list<array<string, mixed>>}>, removed: list<string>, notify: list<string>}, welcome_rows: array<int, string>, remote_welcomes: array<string, string>, remove_devices: list<int>, dropped_remote: list<array{address: string, device_id: string}>, wire_added: list<array{address: string, device_id: string}>, wire_dropped: list<array{address: string, device_id: string}>}
 */
final class DeliveryService
{
    public const MAX_KEY_PACKAGES = 50;
    public const MAX_BLOB = 2 * 1024 * 1024;
    /**
     * Candidate delivery keys one epoch may hold. Honest members all register the same
     * key; every extra one comes from a member account (one each) or a peer server (two
     * each) and costs one more HMAC per sealed post, so the number stays small.
     */
    public const MAX_DELIVERY_KEYS = 4;
    public const DELIVERY_KEY_WINDOW = 30 * 86400;
    /**
     * Sealed posts a group accepts per window from this server's clients, and forwarded
     * messages it accepts per window from each peer server.
     */
    public const SEALED_PER_GROUP = 300;
    public const SEALED_WINDOW = 10;

    public function __construct(
        private readonly DeviceRepository $devices,
        private readonly UserRepository $users,
        private readonly ConversationRepository $conversations,
        private readonly MessageRepository $messages,
        private readonly TransparencyLog $log,
        private readonly EventBus $events,
        private readonly ChatService $chat,
        private readonly ?FederatedConversations $federated = null,
        private readonly ?CommunityService $communities = null,
        private readonly ?KeyPackageThrottle $claims = null,
        private readonly ?RateLimiter $limiter = null,
        private readonly SealPolicy $seals = SealPolicy::Allow,
    ) {
    }

    /**
     * Bind a new device to the account. The binding is signed by the account's
     * long-term Ed25519 key, which is what the transparency log already vouches for,
     * and the device's MLS signature key is appended to the log too, so a server
     * that invents a device would be caught by the owner's audit.
     *
     * @return array<string, mixed>
     */
    public function registerDevice(int $userId, string $deviceId, string $label, string $mlsSignaturePublic, string $registrationSignature): array
    {
        if (preg_match('/^[0-9a-f]{32}$/', $deviceId) !== 1) {
            throw new HttpError(422, 'Malformed device id.');
        }
        $label = mb_substr(trim($label), 0, 64) ?: 'Device';
        $signPublic = self::bytes($mlsSignaturePublic, 32, 'MLS signature key');
        $signature = self::bytes($registrationSignature, 64, 'registration signature');

        $user = $this->users->findById($userId) ?? throw new HttpError(401, 'Unknown user.');
        // The binding names the MLS key in its base64 form, the same form the transparency log and the browser use.
        if (!sodium_crypto_sign_verify_detached($signature, self::bindingMessage($userId, $deviceId, base64_encode($signPublic)), self::bytes($user['sign_public'], SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES, 'identity key'))) {
            throw new HttpError(422, 'The device binding is not signed by your identity key.');
        }

        // A revoked id stays revoked: the binding signature is public, so replaying it must not revive the device.
        if ($this->devices->isRevoked($userId, $deviceId)) {
            throw new HttpError(403, 'That device was revoked. Set the app up again to get a new device.');
        }
        $existing = $this->devices->find($userId, $deviceId);
        if ($existing !== null && base64_decode($existing['mls_signature_public']) !== $signPublic) {
            throw new HttpError(409, 'That device id is already bound to a different key.');
        }

        $id = $this->devices->register($userId, $deviceId, $label, $signPublic, $signature);
        if ($existing === null) {
            $this->log->appendDevice($userId, $user['username'], $deviceId, $signPublic);
        }

        return $this->devices->findById($id) ?? throw new \RuntimeException('Device vanished.');
    }

    /** What the device signs with the account's identity key. Mirrors crypto.js. */
    public static function bindingMessage(int $userId, string $deviceId, string $mlsSignaturePublic): string
    {
        return "ams:device:v1:{$userId}:{$deviceId}:" . $mlsSignaturePublic;
    }

    /** @param list<string> $packages base64 MlsMessage(KeyPackage) blobs */
    public function publishKeyPackages(int $userId, string $deviceId, array $packages, bool $replace = false): int
    {
        $device = $this->requireDevice($userId, $deviceId);
        if ($replace) {
            $this->devices->discardUnclaimed($device['id']);
        } else {
            $this->devices->discardExpired($device['id']);
        }
        $raw = [];
        foreach ($packages as $b64) {
            $raw[] = self::blob($b64, 'key package');
        }
        $had = $this->devices->unclaimedCount($device['id']);
        $room = self::MAX_KEY_PACKAGES - $had;
        $raw = array_slice($raw, 0, max(0, $room));
        if ($had === 0 && $raw !== [] && $this->conversations->conversationsOfDevice($device['id']) === []) {
            // First packages of a device that sits in no group yet: my other sessions can
            // now add it to our groups and hand it history.
            $this->events->publish([$userId], 'device.added', ['device' => ['id' => $device['id'], 'device_id' => $deviceId, 'label' => $device['label']]]);
            // People who share a conversation with me add it if none of my devices is online.
            $this->events->publish($this->conversations->peerIds($userId), 'member.device', ['user_id' => $userId]);
        }
        if ($raw !== []) {
            $this->devices->addKeyPackages($device['id'], $raw);
        }
        $this->devices->touch($device['id']);

        return $this->devices->unclaimedCount($device['id']);
    }

    /**
     * Devices of the named users with one key package claimed for each, ready to be
     * added to a group. Devices that are out of packages are listed without one.
     *
     * @param list<string> $usernames
     * @return array{users: list<array<string, mixed>>, devices: list<array<string, mixed>>}
     */
    public function claimKeyPackages(int $userId, array $usernames): array
    {
        [$local, $remote] = $this->splitNames($usernames);
        $users = $local === [] ? [] : $this->users->findManyByUsername($local);
        if (($local !== [] && $users === []) || ($local === [] && $remote === [])) {
            throw new HttpError(404, 'Some of those people do not exist.');
        }
        $others = [];
        foreach ($users as $u) {
            if ((int) $u['id'] !== $userId) {
                $others[] = 'u' . (int) $u['id'];
            }
        }
        foreach ($remote as $address) {
            $others[] = (string) $address;
        }
        $this->claims?->local($userId, $others);
        $devices = $users === [] ? [] : $this->devices->forUsers(array_column($users, 'id'));
        $claimed = $this->devices->claimKeyPackages(array_column($devices, 'id'), $userId);

        foreach ($devices as &$device) {
            $device['key_package'] = isset($claimed[$device['id']]) ? base64_encode($claimed[$device['id']]) : null;
            unset($device['packages']);
        }
        unset($device);
        if ($remote !== [] && $this->federated !== null) {
            // Claimed through each person's own server, and only for devices their log binds.
            $devices = [...$devices, ...$this->federated->claimKeyPackages($remote)];
        }

        return ['users' => $users, 'devices' => $devices];
    }

    /**
     * Create an MLS conversation. The creator has already built the group locally and
     * committed the first members; we store the Welcome for each added device and the
     * commit as the first entry of the transcript. `$conversationUid` is the random id the
     * creator bound the group to (see ConversationUid); clients from before the binding
     * send none.
     *
     * @param list<string>          $usernames
     * @param array<int|string, string> $welcomes device row id => base64 Welcome
     * @return array<string, mixed>
     */
    public function create(int $userId, string $deviceId, string $kind, array $usernames, ?string $title, string $groupId, string $commit, array $welcomes, ?int $communityId = null, bool $broadcast = false, ?string $conversationUid = null): array
    {
        $device = $this->requireDevice($userId, $deviceId);
        if (!in_array($kind, ['direct', 'group'], true)) {
            throw new HttpError(422, 'Unknown conversation kind.');
        }
        if (preg_match('/^[0-9a-f]{32}$/', $groupId) !== 1) {
            throw new HttpError(422, 'Malformed group id.');
        }
        $conversationUid = $this->unusedUid($conversationUid);
        [$otherIds, $addresses] = $this->otherFounders($userId, $usernames);
        if ($kind === 'direct') {
            if (count($otherIds) + count($addresses) !== 1) {
                throw new HttpError(422, 'A direct conversation has exactly two people.');
            }
            $existing = $otherIds === [] ? null : $this->conversations->findDirectId($userId, $otherIds[0]);
            if ($existing !== null) {
                return ['conversation' => $this->chat->conversation($userId, $existing), 'created' => false];
            }
            $title = null;
        } else {
            $title = self::groupTitle($title);
        }

        $memberIds = [$userId, ...$otherIds];
        $this->checkCommunityPlacement($userId, $kind, $memberIds, $addresses, $communityId, $broadcast);
        // People on other servers are looked up there and proven against their own logs.
        $remote = $addresses !== [] && $this->federated !== null ? $this->federated->resolve($addresses) : [];
        [$localWelcomes, $remoteWelcomes] = $this->splitWelcomes($welcomes, $remote);
        $welcomeRows = $this->validateWelcomes($localWelcomes, $memberIds, $device['id']);
        $commitRaw = self::blob($commit, 'commit');

        $id = $this->conversations->transaction(function () use ($kind, $title, $userId, $memberIds, $groupId, $welcomeRows, $device, $commitRaw, $remote, $remoteWelcomes, $communityId, $broadcast, $conversationUid): int {
            $id = $this->conversations->createMls($kind, $title, $userId, $memberIds, $groupId, conversationUid: $conversationUid);
            if ($communityId !== null) {
                $this->communities?->attach($id, $communityId, $broadcast);
            }
            $this->conversations->storeWelcomes($id, 1, $welcomeRows);
            $this->conversations->addDevices($id, [$device['id'], ...array_keys($welcomeRows)], 1);
            // The founding commit is made in epoch 0, before anyone else exists; members learn
            // the group from their Welcome, so nobody needs to replay it.
            $commitRow = $this->messages->createMls($id, 0, $userId, $device['id'], 'commit', $commitRaw);
            if ($remote !== [] && $this->federated !== null) {
                // Queued in the same transaction: the conversation and its announcement
                // to the other servers exist together or not at all.
                $this->federated->announce($id, $kind, $title, $groupId, $userId, $remote, $remoteWelcomes, $commitRow, $conversationUid);
            }

            return $id;
        });
        $this->events->publish($memberIds, 'conversation.created', ['conversation_id' => $id]);
        $this->federated?->flush();

        return ['conversation' => $this->chat->conversation($userId, $id), 'created' => true];
    }

    /** A well-formed conversation uid no other conversation holds, or null for none. */
    private function unusedUid(?string $conversationUid): ?string
    {
        $conversationUid = ConversationUid::parse($conversationUid);
        if ($conversationUid !== null && $this->conversations->findByUid($conversationUid) !== null) {
            throw new HttpError(409, 'Another conversation already has that uid.');
        }

        return $conversationUid;
    }

    /**
     * The people a new conversation starts with besides its creator: ids of local users,
     * and addresses of people on other servers. Every local name must exist.
     *
     * @param list<string> $usernames
     * @return array{0: list<int>, 1: list<string>}
     */
    private function otherFounders(int $userId, array $usernames): array
    {
        [$usernames, $addresses] = $this->splitNames($usernames);
        $others = $usernames === [] ? [] : $this->users->findManyByUsername($usernames);
        if (($usernames === [] && $addresses === []) || count($others) !== count($usernames)) {
            throw new HttpError(404, 'Some of those people do not exist.');
        }
        $otherIds = array_column($others, 'id');
        if (in_array($userId, $otherIds, true)) {
            throw new HttpError(422, "You don't need to add yourself.");
        }

        return [$otherIds, $addresses];
    }

    private static function groupTitle(?string $title): string
    {
        $title = trim((string) $title);
        if ($title === '' || mb_strlen($title) > 64) {
            throw new HttpError(422, 'Groups need a name of up to 64 characters.');
        }

        return $title;
    }

    /**
     * Move a v3 conversation onto MLS. The caller built a fresh group and added every
     * other member's devices; the server records the group, keeps the v3 epochs for the
     * history and refuses v3 traffic from now on. Every member needs at least one device
     * in the new tree, otherwise they would lose the conversation. The new group is bound
     * to the conversation's uid; a conversation without one (from before the binding)
     * takes the uid the caller sends, and keeps it from then on.
     *
     * @param array<int|string, string> $welcomes device row id => Welcome
     * @return array<string, mixed>
     */
    public function migrate(int $userId, string $deviceId, int $conversationId, int $epoch, string $groupId, string $commit, array $welcomes, ?string $conversationUid = null): array
    {
        $device = $this->requireDevice($userId, $deviceId);
        $conversation = $this->requireMigratable($userId, $conversationId, $groupId);
        $currentUid = $conversation['conversation_uid'] ?? null;
        $conversationUid = $this->migrationUid($currentUid, $conversationUid);
        $memberIds = $this->conversations->memberIds($conversationId);
        $commitRaw = self::blob($commit, 'commit');
        // Re-keying an MLS conversation builds a fresh tree, so devices already in the old
        // one are not "already in the tree" for this purpose.
        $welcomeRows = $this->validateWelcomes($welcomes, $memberIds, $device['id']);
        $this->requireEveryMemberWelcomed($conversationId, $userId, $memberIds, $welcomeRows);

        try {
            $wasMls = $conversation['protocol'] === 'mls';
            [$newEpoch, $row] = $this->conversations->transaction(function () use ($conversationId, $epoch, $groupId, $userId, $device, $welcomeRows, $commitRaw, $wasMls, $currentUid, $conversationUid): array {
                if ($currentUid === null && $conversationUid !== null) {
                    $this->conversations->bindUid($conversationId, $conversationUid);
                }
                $newEpoch = $wasMls
                    ? $this->conversations->rekeyMls($conversationId, $epoch, $groupId, $userId)
                    : $this->conversations->convertToMls($conversationId, $epoch, $groupId, $userId);
                $this->replaceTree($conversationId, $newEpoch, (int) $device['id'], $welcomeRows);
                // Stored under the last v3 epoch, like a founding commit in epoch 0: members
                // learn the group from their Welcome and skip it.
                $row = $this->messages->createMls($conversationId, $epoch, $userId, $device['id'], 'commit', $commitRaw);

                return [$newEpoch, $row];
            });
        } catch (\DomainException $e) {
            throw new HttpError(409, $e->getMessage());
        }

        // The protocol change goes out before the commit so a member that sees the
        // commit first does not take it for a downgrade.
        $envelope = MessageRepository::envelope($row);
        $this->events->publish($memberIds, 'conversation.updated', ['conversation_id' => $conversationId, 'epoch' => $newEpoch]);
        $this->events->publish($memberIds, 'message.created', ['message' => $envelope]);
        $this->notifyWelcomed($conversationId, $memberIds, $welcomeRows);

        return ['message' => $envelope, 'conversation' => $this->chat->conversation($userId, $conversationId)];
    }

    /**
     * The conversation a migration moves, once it is clear that it may: the user is a
     * member, the group id is well formed and new, and no other server takes part.
     *
     * @return array<string, mixed>
     */
    private function requireMigratable(int $userId, int $conversationId, string $groupId): array
    {
        $conversation = $this->conversations->find($conversationId);
        if ($conversation === null || !$this->conversations->isMember($conversationId, $userId)) {
            throw new HttpError(404, 'Conversation not found.');
        }
        if (preg_match('/^[0-9a-f]{32}$/', $groupId) !== 1) {
            throw new HttpError(422, 'Malformed group id.');
        }
        if ($this->spansServers($conversation)) {
            throw new HttpError(422, 'A conversation that spans servers cannot move to a new group yet. Re-key it with a commit instead.');
        }
        if ($conversation['protocol'] === 'mls' && $groupId === $this->chat->conversation($userId, $conversationId)['group_id']) {
            throw new HttpError(409, 'That is the group this conversation already runs on.');
        }

        return $conversation;
    }

    /**
     * Inside a migration: the new tree holds the migrating device and every welcomed one.
     * Devices of the old tree that got no Welcome are out; their owner's open session adds
     * them back like any other new device.
     *
     * @param array<int, string> $welcomeRows device row id => raw welcome
     */
    private function replaceTree(int $conversationId, int $newEpoch, int $deviceRowId, array $welcomeRows): void
    {
        $inTree = [$deviceRowId, ...array_keys($welcomeRows)];
        $this->conversations->storeWelcomes($conversationId, $newEpoch, $welcomeRows);
        $left = array_values(array_diff(array_column($this->conversations->devicesIn($conversationId), 'id'), $inTree));
        $this->conversations->removeDevices($conversationId, $left, $newEpoch);
        // A Welcome they never fetched opened the old group, which is gone now.
        foreach ($left as $gone) {
            $this->conversations->deleteWelcome($conversationId, (int) $gone);
        }
        $this->conversations->addDevices($conversationId, $inTree, $newEpoch);
    }

    /**
     * Append a commit. Must be for the conversation's current epoch; advances it.
     *
     * @param array<int|string, string> $welcomes device row id => base64 Welcome, for devices this commit adds
     * @param list<string>          $addUsernames
     * @param list<string>          $removeUsernames
     * @param list<int|string>      $removeDevices  device row ids, or name@host/device for remote ones, this commit drops
     * @return array<string, mixed>
     */
    public function commit(int $userId, string $deviceId, int $conversationId, int $epoch, string $commit, array $welcomes, array $addUsernames, array $removeUsernames, array $removeDevices = []): array
    {
        $device = $this->requireDevice($userId, $deviceId);
        $conversation = $this->requireMlsMembership($userId, $conversationId);
        if ($conversation['origin_host'] !== null) {
            return $this->commitThroughOrigin($userId, $device, $conversation, $epoch, $commit, $welcomes, $addUsernames, $removeUsernames, $removeDevices);
        }
        $memberIds = $this->conversations->memberIds($conversationId);
        $commitRaw = self::blob($commit, 'commit');
        $plan = $this->planCommit($userId, $device, $conversation, $memberIds, $welcomes, $addUsernames, $removeUsernames, $removeDevices);

        try {
            [$newEpoch, $row] = $this->conversations->transaction(function () use ($conversationId, $epoch, $userId, $device, $commitRaw, $plan): array {
                $newEpoch = $this->conversations->advanceMlsEpoch($conversationId, $epoch, $plan['add_ids'], $plan['remove_ids']);
                $this->conversations->storeWelcomes($conversationId, $newEpoch, $plan['welcome_rows']);
                $this->conversations->addDevices($conversationId, array_keys($plan['welcome_rows']), $newEpoch);
                $this->conversations->removeDevices($conversationId, array_values(array_unique($plan['remove_devices'])), $newEpoch);
                $row = $this->messages->createMls($conversationId, $epoch, $userId, $device['id'], 'commit', $commitRaw);
                $this->mirrorCommit($conversationId, $newEpoch, $row, $plan);
                // Sending stays blocked until every stale device is out of the tree.
                $this->conversations->setRotationRequired($conversationId, $this->federated?->blocked($conversationId) ?? $this->conversations->staleDevices($conversationId) !== []);

                return [$newEpoch, $row];
            });
        } catch (\DomainException $e) {
            throw new HttpError(409, $e->getMessage());
        }
        $this->federated?->flush();

        $envelope = MessageRepository::envelope($row);
        $this->publishCommit($conversationId, $newEpoch, $envelope, [...$memberIds, ...$plan['add_ids']], $plan['welcome_rows'], $plan['remove_ids']);

        return ['message' => $envelope, 'conversation' => $this->chat->conversation($userId, $conversationId)];
    }

    /**
     * Check a commit on a conversation hosted here and work out everything it changes:
     * who joins and leaves on either side, the Welcomes, and which devices go. Nothing is
     * written; remote additions are resolved against their servers' logs.
     *
     * @param array<string, mixed>      $device
     * @param array<string, mixed>      $conversation
     * @param list<int>                 $memberIds
     * @param array<int|string, string> $welcomes
     * @param list<string>              $addUsernames
     * @param list<string>              $removeUsernames
     * @param list<int|string>          $removeDevices
     * @return CommitPlan
     */
    private function planCommit(int $userId, array $device, array $conversation, array $memberIds, array $welcomes, array $addUsernames, array $removeUsernames, array $removeDevices): array
    {
        $conversationId = (int) $conversation['id'];
        [$addLocal, $addRemote] = $this->splitNames($addUsernames);
        [$removeLocal, $removeRemote] = $this->splitNames($removeUsernames);
        [$added, $addIds] = $addUsernames === [] ? [[], []] : $this->localAdditions($conversation, $addLocal, $memberIds);
        $removeIds = $removeLocal === [] ? [] : array_values(array_intersect(array_column($this->users->findManyByUsername($removeLocal), 'id'), $memberIds));
        if ($addUsernames !== [] || $removeUsernames !== []) {
            $this->checkCommunityMembershipChange($userId, $conversation, $addIds, $addRemote !== [] || $removeRemote !== []);
        }
        $membership = ['added' => [], 'removed' => [], 'notify' => []];
        if (($addRemote !== [] || $removeRemote !== []) && $this->federated !== null) {
            $membership = $this->federated->prepareMembership($conversationId, $addRemote, $removeRemote);
        }
        [$localWelcomes, $remoteWelcomes] = $this->splitWelcomes($welcomes, $membership['added']);
        $welcomeRows = $this->validateWelcomes($localWelcomes, [...$memberIds, ...$addIds], $device['id'], $conversationId);
        $localDrops = array_values(array_filter($removeDevices, 'is_int'));
        $remoteDrops = array_values(array_filter($removeDevices, 'is_string'));
        $droppedRemote = $remoteDrops === [] ? [] : ($this->federated?->droppableRemote($conversationId, $remoteDrops, $membership['removed']) ?? throw new HttpError(422, 'That device cannot be removed by this commit.'));
        $dropDevices = $this->localDeviceDrops($conversationId, $userId, $removeIds, $localDrops);
        $droppedRemote = $this->withDevicesOfRemovedRemotes($conversationId, $membership['removed'], $droppedRemote);
        $wireDropped = [...$this->wireDevices($conversationId, $dropDevices), ...$droppedRemote];
        $wireAdded = [...$this->wireDevices($conversationId, array_keys($welcomeRows), [...$memberIds, ...$addIds]), ...self::wireRemoteDevices($remoteWelcomes)];

        return [
            'added' => $added,
            'add_ids' => $addIds,
            'remove_ids' => $removeIds,
            'membership' => $membership,
            'welcome_rows' => $welcomeRows,
            'remote_welcomes' => $remoteWelcomes,
            'remove_devices' => $dropDevices,
            'dropped_remote' => $droppedRemote,
            'wire_added' => $wireAdded,
            'wire_dropped' => $wireDropped,
        ];
    }

    /**
     * In a community, adding or removing people is for its owner and admins, and only
     * people who belong to the community can be added. Dropping stale devices is not
     * a membership change and is not checked here.
     *
     * @param array<string, mixed> $conversation
     * @param list<int>            $addIds
     */
    private function checkCommunityMembershipChange(int $userId, array $conversation, array $addIds, bool $touchesRemote): void
    {
        $communityId = isset($conversation['community_id']) ? (int) $conversation['community_id'] : 0;
        if ($communityId <= 0) {
            return;
        }
        if ($touchesRemote || $this->communities === null) {
            throw new HttpError(422, 'Community conversations are for people on this server.');
        }
        $this->communities->checkMembershipChange($userId, $communityId, $addIds);
    }

    /**
     * Remote devices a commit welcomes, in wire form.
     *
     * @param array<string, string> $remoteWelcomes address/device_id => raw welcome
     * @return list<array{address: string, device_id: string}>
     */
    private static function wireRemoteDevices(array $remoteWelcomes): array
    {
        $wire = [];
        foreach (FederatedConversations::devicesByAddress($remoteWelcomes) as $address => $deviceIds) {
            foreach ($deviceIds as $deviceId) {
                $wire[] = ['address' => $address, 'device_id' => $deviceId];
            }
        }

        return $wire;
    }

    /**
     * Inside the commit's transaction: record the remote side of the change and queue it
     * for every server in the conversation. Does nothing for a conversation that stays on
     * this server.
     *
     * @param array<string, mixed> $row the stored commit
     * @param CommitPlan $plan
     */
    private function mirrorCommit(int $conversationId, int $newEpoch, array $row, array $plan): void
    {
        $federated = $this->federated;
        $membership = $plan['membership'];
        if ($federated === null || ($this->conversations->remoteHosts($conversationId) === [] && $membership['added'] === [])) {
            return;
        }
        $this->conversations->addRemoteMembers($conversationId, $membership['added'], $newEpoch, true);
        foreach (FederatedConversations::devicesByAddress($plan['remote_welcomes']) as $address => $deviceIds) {
            $this->conversations->addRemoteDevices($conversationId, $address, $deviceIds, $newEpoch);
        }
        $this->conversations->removeRemoteMembers($conversationId, $membership['removed'], $newEpoch);
        $this->conversations->removeRemoteDevices($conversationId, $plan['dropped_remote'], $newEpoch);
        $localAdded = array_values(array_filter($plan['added'], static fn (array $u) => in_array($u['id'], $plan['add_ids'], true)));
        $removedAddresses = [...$membership['removed'], ...array_map(fn (int $id) => $federated->addressOf((string) ($this->users->findById($id)['username'] ?? '')), $plan['remove_ids'])];
        $federated->fanOut($conversationId, $row, [
            'new_epoch' => $newEpoch,
            'added' => [...array_map(fn (array $u) => $this->localAsRemote($u), $localAdded), ...$membership['added']],
            'removed' => $removedAddresses,
            'added_devices' => $plan['wire_added'],
            'removed_devices' => $plan['wire_dropped'],
            'welcomes' => $plan['remote_welcomes'],
            'notify' => $membership['notify'],
        ]);
    }

    /**
     * Tell members about a stored commit: the message, any Welcomes, the new epoch, and
     * each removed person that they are out.
     *
     * @param array<string, mixed> $envelope
     * @param list<int>            $audience members before the commit plus those it adds
     * @param array<int, string>   $welcomeRows
     * @param list<int>            $removeIds
     */
    private function publishCommit(int $conversationId, int $newEpoch, array $envelope, array $audience, array $welcomeRows, array $removeIds): void
    {
        $this->events->publish($audience, 'message.created', ['message' => $envelope]);
        if ($welcomeRows !== []) {
            $this->notifyWelcomed($conversationId, $audience, $welcomeRows);
        }
        $this->events->publish($audience, 'conversation.updated', ['conversation_id' => $conversationId, 'epoch' => $newEpoch]);
        foreach ($removeIds as $removedId) {
            $this->events->publish([$removedId], 'conversation.left', ['conversation_id' => $conversationId]);
        }
    }

    /**
     * A conversation in a community holds only people on this server and passes the
     * community's rules; a broadcast channel exists only inside a community.
     *
     * @param list<int>    $memberIds
     * @param list<string> $addresses remote members
     */
    private function checkCommunityPlacement(int $userId, string $kind, array $memberIds, array $addresses, ?int $communityId, bool $broadcast): void
    {
        if ($communityId === null) {
            if ($broadcast) {
                throw new HttpError(422, 'Channels belong to a community.');
            }

            return;
        }
        if ($addresses !== [] || $this->communities === null) {
            throw new HttpError(422, 'Community conversations are for people on this server.');
        }
        $this->communities->checkNewConversation($userId, $communityId, $kind, $memberIds);
    }

    /**
     * The uid a migrated group is bound to. A conversation keeps the uid it has; one
     * from before the binding takes the caller's, if no other conversation holds it.
     */
    private function migrationUid(?string $currentUid, ?string $requested): ?string
    {
        $requested = ConversationUid::parse($requested);
        if ($currentUid !== null && $requested !== null && $requested !== $currentUid) {
            throw new HttpError(422, 'The new group must be bound to the conversation uid it already has.');
        }
        if ($currentUid === null && $requested !== null && $this->conversations->findByUid($requested) !== null) {
            throw new HttpError(409, 'Another conversation already has that uid.');
        }

        return $requested;
    }

    /**
     * Refuse a migration that would leave a member without a device in the new tree:
     * they would lose the conversation.
     *
     * @param list<int>             $memberIds
     * @param array<int, string>    $welcomeRows device row id => Welcome
     */
    private function requireEveryMemberWelcomed(int $conversationId, int $userId, array $memberIds, array $welcomeRows): void
    {
        $covered = [$userId => true];
        foreach ($this->devices->forUsers($memberIds) as $row) {
            if (isset($welcomeRows[$row['id']])) {
                $covered[(int) $row['user_id']] = true;
            }
        }
        $missing = array_values(array_filter($memberIds, static fn (int $id) => !isset($covered[$id])));
        if ($missing !== []) {
            $names = array_column(array_filter($this->conversations->members($conversationId), static fn (array $m) => in_array((int) $m['id'], $missing, true)), 'username');
            throw new HttpError(409, 'Everyone needs an MLS device before the conversation can move: ' . implode(', ', $names) . '.');
        }
    }

    /**
     * Local people a commit adds: the user rows found, and the ids of those not
     * already members.
     *
     * @param array<string, mixed> $conversation
     * @param list<string>         $usernames
     * @param list<int>            $memberIds
     * @return array{0: list<array<string, mixed>>, 1: list<int>}
     */
    private function localAdditions(array $conversation, array $usernames, array $memberIds): array
    {
        if ($conversation['kind'] !== 'group') {
            throw new HttpError(422, 'People can only be added to groups.');
        }
        $added = $usernames === [] ? [] : $this->users->findManyByUsername($usernames);
        $addIds = array_values(array_diff(array_column($added, 'id'), $memberIds));
        if (count($added) !== count($usernames)) {
            throw new HttpError(422, 'Pick people who exist.');
        }

        return [$added, $addIds];
    }

    /**
     * Local device rows a commit drops: the ones it names, which must be droppable,
     * plus every device of the people it removes.
     *
     * A commit may drop devices that are stale (revoked, or their owner left), devices
     * of the people it removes, and the committer's own other devices. Nothing else.
     *
     * @param list<int> $removeIds
     * @param list<int> $requested
     * @return list<int>
     */
    private function localDeviceDrops(int $conversationId, int $userId, array $removeIds, array $requested): array
    {
        $inTree = $this->conversations->devicesIn($conversationId);
        $droppable = [];
        foreach ($inTree as $d) {
            if (in_array($d['user_id'], $removeIds, true) || $d['user_id'] === $userId) {
                $droppable[$d['id']] = true;
            }
        }
        foreach ($this->conversations->staleDevices($conversationId) as $d) {
            $droppable[$d['id']] = true;
        }
        foreach ($requested as $id) {
            if (!isset($droppable[$id])) {
                throw new HttpError(422, 'That device cannot be removed by this commit.');
            }
        }
        $drops = $requested;
        foreach ($inTree as $d) {
            if (in_array($d['user_id'], $removeIds, true)) {
                $drops[] = $d['id'];
            }
        }

        return $drops;
    }

    /**
     * Devices of people leaving the remote side go with them.
     *
     * @param list<string>                                     $removedAddresses
     * @param list<array{address: string, device_id: string}> $dropped
     * @return list<array{address: string, device_id: string}>
     */
    private function withDevicesOfRemovedRemotes(int $conversationId, array $removedAddresses, array $dropped): array
    {
        foreach ($removedAddresses === [] ? [] : $this->conversations->remoteDevices($conversationId) as $d) {
            if (in_array($d['address'], $removedAddresses, true) && !in_array($d, $dropped, true)) {
                $dropped[] = ['address' => $d['address'], 'device_id' => $d['device_id']];
            }
        }

        return $dropped;
    }

    /**
     * Tell whoever owns a welcomed device, including a member whose new device was
     * just added; "new member" is not the same set.
     *
     * @param list<int>             $userIds
     * @param array<int, mixed>     $welcomeRows keyed by device row id
     */
    private function notifyWelcomed(int $conversationId, array $userIds, array $welcomeRows): void
    {
        $owners = array_map('intval', array_column(array_filter($this->devices->forUsers($userIds), static fn (array $d) => isset($welcomeRows[$d['id']])), 'user_id'));
        $this->events->publish(array_values(array_unique($owners)), 'mls.welcome', ['conversation_id' => $conversationId]);
    }

    /** @return array<string, mixed> the stored envelope */
    public function send(int $userId, string $deviceId, int $conversationId, int $epoch, string $message): array
    {
        $device = $this->requireDevice($userId, $deviceId);
        $conversation = $this->requireMlsMembership($userId, $conversationId);
        if ($epoch !== (int) $conversation['current_epoch']) {
            throw new HttpError(409, 'The group moved to a new epoch. Process pending commits and try again.');
        }
        if ((int) $conversation['rotation_required'] === 1) {
            // Same rule as v3's "someone left": the tree still holds a device that must not
            // read what comes next. Whoever sends first has to commit its removal.
            throw new HttpError(409, 'A revoked or departed device is still in the group: remove it with a commit before sending.');
        }
        $blob = self::blob($message, 'message');
        if ($conversation['origin_host'] !== null && $this->federated !== null) {
            // Hosted elsewhere: the origin orders it, then this mirror keeps its copy.
            $user = $this->users->findById($userId) ?? throw new HttpError(401, 'Unknown user.');
            $reply = $this->federated->forward($conversation, ['kind' => 'message', 'sender' => $this->federated->addressOf($user['username']), 'epoch' => $epoch, 'blob' => $message]);
            $row = $this->messages->createFederated($conversationId, $epoch, 'message', $blob, $userId, $device['id'], null, self::originId($reply));
        } else {
            $row = $this->messages->createMls($conversationId, $epoch, $userId, $device['id'], 'message', $blob);
            $this->federated?->fanOut($conversationId, $row);
        }
        $this->conversations->markRead($conversationId, $userId, (int) $row['id']);

        $envelope = MessageRepository::envelope($row);
        $this->events->publish($this->conversations->memberIds($conversationId), 'message.created', ['message' => $envelope]);
        $this->federated?->flush();

        return ['message' => $envelope];
    }

    /** What a sealed tag authenticates: the group, the epoch and the exact blob. */
    public static function sealedMessage(int $conversationId, int $epoch, string $message): string
    {
        return "ams:sealed:v1:{$conversationId}:{$epoch}:{$message}";
    }

    /**
     * Whether a sealed tag verifies under any of an epoch's candidate keys.
     *
     * @param list<string> $keys
     */
    public static function tagVerifies(string $tag, string $message, array $keys): bool
    {
        if (strlen($tag) !== SODIUM_CRYPTO_AUTH_BYTES) {
            return false;
        }
        foreach ($keys as $key) {
            if (sodium_crypto_auth_verify($tag, $message, $key)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Members derive the epoch's delivery key from the MLS exporter and register it
     * here. The server can verify sealed tags with it and nothing else: it is not a
     * message key and does not come from one.
     *
     * The server cannot tell the right key from a wrong one, so an epoch holds a few
     * candidates and a tag may verify under any of them. Each account may add one new
     * candidate per epoch; a key already held costs nothing.
     *
     * @return array{epoch: int, sealed: bool}
     */
    public function registerDeliveryKey(int $userId, int $conversationId, int $epoch, string $key): array
    {
        $conversation = $this->requireMlsMembership($userId, $conversationId);
        if ($epoch !== (int) $conversation['current_epoch']) {
            throw new HttpError(409, 'The group moved to a new epoch. Process pending commits and try again.');
        }
        $raw = base64_decode($key, true);
        if ($raw === false || strlen($raw) !== SODIUM_CRYPTO_AUTH_KEYBYTES) {
            throw new HttpError(422, 'Malformed delivery key.');
        }
        $held = in_array($raw, $this->conversations->deliveryKeys($conversationId, $epoch), true);
        $charge = "dk:u{$userId}:{$conversationId}:{$epoch}";
        // The slot is taken before the key is stored, so overlapping requests from one
        // account cannot each pass the check and fill the epoch.
        if (!$held && $this->limiter !== null && !$this->limiter->reserve($charge, 1, self::DELIVERY_KEY_WINDOW)) {
            if (in_array($raw, $this->conversations->deliveryKeys($conversationId, $epoch), true)) {
                return ['epoch' => $epoch, 'sealed' => true];
            }
            throw new HttpError(409, 'You already registered a different delivery key for this epoch.');
        }
        try {
            if (!$held && $conversation['origin_host'] !== null && $this->federated !== null) {
                // The origin checks sealed posts too, so it has to hold the key first.
                $this->federated->forward($conversation, ['kind' => 'delivery-key', 'epoch' => $epoch, 'key' => $key]);
            }
            if (!$this->conversations->addDeliveryKey($conversationId, $epoch, $raw, self::MAX_DELIVERY_KEYS)) {
                throw new HttpError(409, 'This epoch already holds as many delivery keys as it can.');
            }
        } catch (\Throwable $e) {
            if (!$held) {
                $this->limiter?->release($charge);
            }
            throw $e;
        }
        if (!$held) {
            if ($conversation['origin_host'] === null && $this->federated !== null) {
                $this->federated->fanOutDeliveryKey($conversationId, $epoch, $raw);
                $this->federated->flush();
            }
        }

        return ['epoch' => $epoch, 'sealed' => true];
    }

    /**
     * Sealed sender: store an MLS message without knowing who in the group sent it.
     * The route has no session; the tag is HMAC(delivery key, group:epoch:blob), so
     * only a member of this epoch can produce it, and the same blob cannot be posted
     * twice. Recipients learn the sender from the MLS credential inside the blob.
     *
     * Only the current epoch's keys are consulted. `$admit` runs last, once the post
     * would be stored (tag valid, current epoch, no rotation pending, not a replay), so
     * a per-group limit there is spent only by members of the current epoch, never by
     * forged posts or by a removed member replaying under an old key.
     *
     * @param (\Closure(): void)|null $admit
     * @return array<string, mixed> the stored envelope
     */
    public function sendSealed(int $conversationId, int $epoch, string $message, string $tag, ?\Closure $admit = null): array
    {
        $conversation = $this->conversations->find($conversationId);
        if ($conversation === null || ($conversation['protocol'] ?? 'v3') !== 'mls') {
            throw new HttpError(404, 'Conversation not found.');
        }

        $current = (int) $conversation['current_epoch'];
        // A sender behind the group is told to catch up whatever its tag, so an honest
        // client retries once it has processed the commit. Past epochs' keys are deleted
        // when the group moves on and are never checked here. That this id is an MLS
        // group was already visible to anyone from the 403/404 split below.
        if ($epoch < $current) {
            throw new HttpError(409, 'The group moved to a new epoch. Process pending commits and try again.');
        }
        $keys = $epoch === $current ? $this->conversations->deliveryKeys($conversationId, $current) : [];
        // One answer for "no such group", "not MLS", "no key yet" and "an epoch the group
        // has not reached".
        if ($keys === []) {
            throw new HttpError(404, 'Conversation not found.');
        }
        $rawTag = base64_decode($tag, true);
        if ($rawTag === false || !self::tagVerifies($rawTag, self::sealedMessage($conversationId, $epoch, $message), $keys)) {
            throw new HttpError(403, 'The delivery tag does not match this group and epoch.');
        }
        if ((int) $conversation['rotation_required'] === 1) {
            throw new HttpError(409, 'A revoked or departed device is still in the group: remove it with a commit before sending.');
        }
        $blob = self::blob($message, 'message');
        if ($this->messages->hasSealedTag($conversationId, $rawTag)) {
            throw new HttpError(409, 'That message was already delivered.');
        }
        if ($admit !== null) {
            $admit();
        }

        $row = $this->storeSealed($conversation, $epoch, $message, $tag, $blob, $rawTag);
        $envelope = MessageRepository::envelope($row);
        $this->events->publish($this->conversations->memberIds($conversationId), 'message.created', ['message' => $envelope]);
        $this->federated?->flush();

        return ['message' => $envelope];
    }

    /**
     * Store a sealed post that passed every check: through the origin when this server
     * holds a mirror, otherwise here, queued for the other servers. A race with the same
     * tag ends in the same 409 as the check before it.
     *
     * @param array<string, mixed> $conversation
     * @return array<string, mixed> the stored row
     */
    private function storeSealed(array $conversation, int $epoch, string $message, string $tag, string $blob, string $rawTag): array
    {
        $conversationId = (int) $conversation['id'];
        try {
            if ($conversation['origin_host'] !== null && $this->federated !== null) {
                // The tag was checked here with the key the whole group agreed on. The
                // origin learns that one of this server's members posted, not which one.
                $reply = $this->federated->forward($conversation, ['kind' => 'message', 'sealed' => true, 'mirror_id' => $conversationId, 'epoch' => $epoch, 'blob' => $message, 'tag' => $tag]);

                return $this->messages->createFederated($conversationId, $epoch, 'message', $blob, null, null, null, self::originId($reply), $rawTag);
            }
            $row = $this->messages->createSealed($conversationId, $epoch, $blob, $rawTag);
            $this->federated?->fanOut($conversationId, $row);

            return $row;
        } catch (\PDOException $e) {
            if ((string) $e->getCode() === '23000') {
                throw new HttpError(409, 'That message was already delivered.');
            }
            throw $e;
        }
    }

    /**
     * Welcomes waiting for this device, oldest first. Each is deleted once fetched
     * and acknowledged by the client with `ackWelcome`.
     *
     * @return list<array<string, mixed>>
     */
    public function welcomes(int $userId, string $deviceId): array
    {
        $device = $this->requireDevice($userId, $deviceId);
        $this->devices->touch($device['id']);

        return $this->conversations->welcomesFor($device['id']);
    }

    public function ackWelcome(int $userId, string $deviceId, int $conversationId): void
    {
        $device = $this->requireDevice($userId, $deviceId);
        $this->conversations->deleteWelcome($conversationId, $device['id']);
    }

    /** @return list<array<string, mixed>> */
    public function devicesOf(int $userId): array
    {
        return $this->devices->forUsers([$userId]);
    }

    /**
     * Revoke a device. The row is marked, its unused key packages and pending welcomes
     * go, the revocation is logged next to the binding, and every MLS group it sits in
     * is blocked for sending until a member commits the leaf out of the tree.
     *
     * @return list<int> conversations that now need a removal commit
     */
    public function revokeDevice(int $userId, string $deviceId): array
    {
        $device = $this->devices->find($userId, $deviceId);
        if ($device === null) {
            throw new HttpError(404, 'Device not found.');
        }
        $user = $this->users->findById($userId) ?? throw new HttpError(401, 'Unknown user.');
        // One transaction: nobody may see the device revoked while its groups are not yet
        // flagged, or a member could post into a group the revoked leaf still reads.
        $affected = $this->conversations->transaction(function () use ($userId, $deviceId, $device, $user): array {
            if (!$this->devices->revoke($userId, $deviceId)) {
                throw new HttpError(404, 'Device not found.');
            }
            $this->devices->discardUnclaimed($device['id']);
            $this->conversations->deleteWelcomesForDevice($device['id']);
            $this->log->appendDeviceRevocation($userId, $user['username'], $deviceId);
            $affected = $this->conversations->conversationsOfDevice($device['id']);
            foreach ($affected as $conversationId) {
                $this->conversations->setRotationRequired($conversationId, true);
            }
            // Other servers in those conversations hear about it from the same transaction.
            $this->federated?->deviceRevoked($user['username'], $deviceId, $affected);

            return $affected;
        });
        $this->federated?->flush();
        foreach ($affected as $conversationId) {
            $this->events->publish($this->conversations->memberIds($conversationId), 'conversation.updated', ['conversation_id' => $conversationId]);
        }
        $this->events->publish([$userId], 'device.revoked', ['device' => ['id' => $device['id'], 'device_id' => $deviceId]]);

        return $affected;
    }

    /**
     * Encrypted history from one of my devices to another. The blob is sealed in the
     * browser with the hybrid post-quantum seal (older clients: to the account's X25519
     * key only, which CLASSICAL_SEALS=refuse turns away). The server checks that both
     * devices are mine, that I am in the conversation, and under that policy the label.
     */
    public function pushSync(int $userId, string $fromDeviceId, int $toDeviceRow, int $conversationId, string $blob): void
    {
        $from = $this->requireDevice($userId, $fromDeviceId);
        $to = $this->devices->findById($toDeviceRow);
        if ($to === null || $to['user_id'] !== $userId || $to['id'] === $from['id']) {
            throw new HttpError(422, 'History can only be handed to another one of your own devices.');
        }
        $this->requireMlsMembership($userId, $conversationId);
        $raw = self::blob($blob, 'sync');
        if (!$this->seals->acceptsClassical() && !SealPolicy::labelledHybridHistory($raw)) {
            throw new HttpError(422, 'This server takes history sealed with the post-quantum seal only. Reload the page to update AMS.');
        }
        $this->devices->storeSync($to['id'], $from['id'], $conversationId, $raw);
        $this->events->publish([$userId], 'device.sync', ['device' => $to['id'], 'conversation_id' => $conversationId]);
    }

    /**
     * Blobs waiting for this device; each is handed out once. Under CLASSICAL_SEALS=refuse
     * a classical blob still queued from before is dropped, not handed out.
     *
     * @return list<array{id: int, from_device: int, conversation_id: int, blob: string}>
     */
    public function pullSync(int $userId, string $deviceId): array
    {
        $device = $this->requireDevice($userId, $deviceId);
        $rows = $this->devices->takeSync($device['id']);
        if ($this->seals->acceptsClassical()) {
            return $rows;
        }

        return array_values(array_filter($rows, static fn (array $r) => SealPolicy::labelledHybridHistory((string) base64_decode($r['blob'], true))));
    }

    public function sealPolicy(): SealPolicy
    {
        return $this->seals;
    }

    /**
     * A member of a mirror commits: the origin orders it, then this server applies it.
     * Only self-updates, the committer's own new devices and dropping revoked or departed
     * devices are allowed here; adding or removing people happens on the origin.
     *
     * @param array<string, mixed> $device
     * @param array<string, mixed> $conversation
     * @param array<array-key, mixed> $welcomes
     * @param list<string> $addUsernames
     * @param list<string> $removeUsernames
     * @param list<int|string> $removeDevices
     * @return array<string, mixed>
     */
    private function commitThroughOrigin(int $userId, array $device, array $conversation, int $epoch, string $commit, array $welcomes, array $addUsernames, array $removeUsernames, array $removeDevices): array
    {
        $federated = $this->federated ?? throw new HttpError(503, 'Federation is not configured on this server.');
        $conversationId = (int) $conversation['id'];
        if ($addUsernames !== [] || $removeUsernames !== []) {
            throw new HttpError(403, "People are added and removed by members on {$conversation['origin_host']}, which hosts this conversation.");
        }
        if ($epoch !== (int) $conversation['current_epoch']) {
            throw new HttpError(409, 'The group moved to a new epoch. Process pending commits and try again.');
        }
        $commitRaw = self::blob($commit, 'commit');
        // Welcomes only for my own devices that are not in the tree yet.
        $welcomeRows = $this->validateWelcomes($welcomes, [$userId], $device['id'], $conversationId);
        $drops = $federated->mirrorDrops($conversationId, $removeDevices);
        $user = $this->users->findById($userId) ?? throw new HttpError(401, 'Unknown user.');
        $me = $federated->addressOf($user['username']);
        $added = array_map(static fn (array $d) => ['address' => $me, 'device_id' => (string) $d['device_id']], array_values(array_filter($this->devices->forUsers([$userId]), static fn (array $d) => isset($welcomeRows[$d['id']]))));

        $reply = $federated->forward($conversation, ['kind' => 'commit', 'sender' => $me, 'epoch' => $epoch, 'blob' => $commit, 'removed_devices' => $drops['wire'], 'added_devices' => $added]);
        try {
            [$newEpoch, $row] = $this->conversations->transaction(function () use ($conversationId, $epoch, $welcomeRows, $drops, $userId, $device, $commitRaw, $reply, $federated): array {
                $newEpoch = $this->conversations->advanceMlsEpoch($conversationId, $epoch, [], []);
                $this->conversations->storeWelcomes($conversationId, $newEpoch, $welcomeRows);
                $this->conversations->addDevices($conversationId, array_keys($welcomeRows), $newEpoch);
                $this->conversations->removeDevices($conversationId, $drops['local'], $newEpoch);
                $this->conversations->removeRemoteDevices($conversationId, $drops['remote'], $newEpoch);
                $row = $this->messages->createFederated($conversationId, $epoch, 'commit', $commitRaw, $userId, $device['id'], null, self::originId($reply));
                $this->conversations->setRotationRequired($conversationId, $federated->blocked($conversationId));

                return [$newEpoch, $row];
            });
        } catch (\DomainException $e) {
            // The origin took it but this mirror could not follow: its next event will retry.
            throw new HttpError(409, $e->getMessage());
        }

        $memberIds = $this->conversations->memberIds($conversationId);
        $envelope = MessageRepository::envelope($row);
        $this->events->publish($memberIds, 'message.created', ['message' => $envelope]);
        if ($welcomeRows !== []) {
            $this->events->publish([$userId], 'mls.welcome', ['conversation_id' => $conversationId]);
        }
        $this->events->publish($memberIds, 'conversation.updated', ['conversation_id' => $conversationId, 'epoch' => $newEpoch]);

        return ['message' => $envelope, 'conversation' => $this->chat->conversation($userId, $conversationId)];
    }

    /**
     * Names as the client sends them: plain usernames, or name@host for people elsewhere.
     *
     * @param list<string> $names
     * @return array{0: list<string>, 1: list<string>} local usernames, remote addresses
     */
    private function splitNames(array $names): array
    {
        $names = array_values(array_unique(array_map(static fn ($u) => strtolower(trim((string) $u)), $names)));
        if ($this->federated === null) {
            return [$names, []];
        }

        return $this->federated->split($names);
    }

    /**
     * Welcomes for local devices are keyed by row id; welcomes for devices on other
     * servers by address/device_id, and only for devices those servers' logs vouch for.
     *
     * @param array<array-key, mixed> $welcomes
     * @param list<array{address: string, devices: list<array<string, mixed>>}> $remote
     * @return array{0: array<int, mixed>, 1: array<string, string>} local (base64), remote (raw)
     */
    private function splitWelcomes(array $welcomes, array $remote): array
    {
        $allowed = FederatedConversations::welcomeKeys($remote);
        $local = [];
        $out = [];
        foreach ($welcomes as $key => $b64) {
            if (is_int($key)) {
                $local[$key] = $b64;
                continue;
            }
            if (!isset($allowed[$key])) {
                throw new HttpError(422, 'A welcome was addressed to a device that is not in this conversation.');
            }
            $out[$key] = self::blob(is_string($b64) ? $b64 : '', 'welcome');
        }

        return [$local, $out];
    }

    /**
     * Local devices in wire form, {address, device_id}.
     *
     * @param list<int> $rowIds
     * @param list<int> $owners users whose devices may be listed (defaults to the tree)
     * @return list<array{address: string, device_id: string}>
     */
    private function wireDevices(int $conversationId, array $rowIds, array $owners = []): array
    {
        if ($this->federated === null || !$this->federated->enabled() || $rowIds === []) {
            return [];
        }
        $rows = $owners === [] ? $this->conversations->devicesIn($conversationId) : $this->devices->forUsers($owners);
        foreach ($this->conversations->staleDevices($conversationId) as $d) {
            $rows[] = $d;
        }
        $out = [];
        foreach ($rows as $d) {
            if (in_array((int) $d['id'], $rowIds, true)) {
                $user = $this->users->findById((int) $d['user_id']);
                if ($user !== null) {
                    $out[(int) $d['id']] = ['address' => $this->federated->addressOf((string) $user['username']), 'device_id' => (string) $d['device_id']];
                }
            }
        }

        return array_values($out);
    }

    /**
     * A local user as other servers see them: an address with raw keys.
     *
     * @param array<string, mixed> $user
     * @return array{address: string, host: string, username: string, display_name: string, box_public: string, sign_public: string}
     */
    private function localAsRemote(array $user): array
    {
        $federated = $this->federated ?? throw new \LogicException('Federation is off.');

        return [
            'address' => $federated->addressOf((string) $user['username']),
            'host' => $federated->host(),
            'username' => (string) $user['username'],
            'display_name' => (string) $user['display_name'],
            'box_public' => base64_decode((string) $user['box_public'], true) ?: '',
            'sign_public' => base64_decode((string) $user['sign_public'], true) ?: '',
        ];
    }

    /** @param array<string, mixed> $conversation */
    private function spansServers(array $conversation): bool
    {
        return ($conversation['origin_host'] ?? null) !== null || $this->conversations->remoteHosts((int) $conversation['id']) !== [];
    }

    /** @param array<string, mixed> $reply the origin's answer to a forwarded message or commit */
    private static function originId(array $reply): int
    {
        $id = is_array($reply['message'] ?? null) ? (int) ($reply['message']['id'] ?? 0) : 0;
        if ($id < 1) {
            throw new HttpError(502, 'The server hosting this conversation answered without a message id.');
        }

        return $id;
    }

    /** @return array<string, mixed> */
    private function requireDevice(int $userId, string $deviceId): array
    {
        return $this->devices->find($userId, $deviceId) ?? throw new HttpError(403, 'This device is not registered. Register it first.');
    }

    /** @return array<string, mixed> */
    private function requireMlsMembership(int $userId, int $conversationId): array
    {
        $conversation = $this->conversations->find($conversationId);
        if ($conversation === null || !$this->conversations->isMember($conversationId, $userId)) {
            throw new HttpError(404, 'Conversation not found.');
        }
        if (($conversation['protocol'] ?? 'v3') !== 'mls') {
            throw new HttpError(422, 'This conversation does not use MLS.');
        }

        return $conversation;
    }

    /**
     * @param array<array-key, mixed> $welcomes
     * @param list<int>                $memberIds
     * @return array<int, string> device row id => raw welcome
     */
    private function validateWelcomes(array $welcomes, array $memberIds, int $senderDeviceId, int $conversationId = 0): array
    {
        $allowed = array_flip(array_column($this->devices->forUsers($memberIds), 'id'));
        $inTree = $conversationId > 0 ? array_flip(array_column($this->conversations->devicesIn($conversationId), 'id')) : [];
        $out = [];
        foreach ($welcomes as $deviceRowId => $b64) {
            $id = (int) $deviceRowId;
            if (!isset($allowed[$id]) || $id === $senderDeviceId) {
                throw new HttpError(422, 'A welcome was addressed to a device that is not in this conversation.');
            }
            if (isset($inTree[$id])) {
                // Two of my tabs raced to add the same new device; the second would add a second leaf.
                throw new HttpError(409, 'That device is already in the group.');
            }
            $out[$id] = self::blob(is_string($b64) ? $b64 : '', 'welcome');
        }

        return $out;
    }

    /** @return non-empty-string */
    private static function bytes(string $b64, int $length, string $what): string
    {
        $raw = base64_decode($b64, true);
        if ($raw === false || $raw === '' || strlen($raw) !== $length) {
            throw new HttpError(422, "Malformed {$what}.");
        }

        return $raw;
    }

    private static function blob(string $b64, string $what): string
    {
        $raw = base64_decode($b64, true);
        if ($raw === false || $raw === '' || strlen($raw) > self::MAX_BLOB) {
            throw new HttpError(422, "Malformed {$what}.");
        }

        return $raw;
    }
}
