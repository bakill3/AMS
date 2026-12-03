<?php

declare(strict_types=1);

namespace Deost\Ams\Mls;

use Deost\Ams\Chat\ChatService;
use Deost\Ams\Http\HttpError;
use Deost\Ams\Realtime\EventBus;
use Deost\Ams\Repository\ConversationRepository;
use Deost\Ams\Repository\DeviceRepository;
use Deost\Ams\Repository\MessageRepository;
use Deost\Ams\Repository\UserRepository;
use Deost\Ams\Transparency\TransparencyLog;

/**
 * The MLS delivery service (RFC 9420 §2.4). The server's whole job here is to hand
 * out key packages, deliver Welcomes, and put commits in one agreed order. Every
 * blob it stores is opaque to it: it can read neither group secrets nor messages.
 *
 * Ordering: a commit for epoch N is accepted only when the conversation is at
 * epoch N, and advances it to N+1. Two clients that commit at once race on a
 * row lock; the loser gets a 409 and must process the winner's commit first.
 */
final class DeliveryService
{
    public const MAX_KEY_PACKAGES = 50;
    public const MAX_BLOB = 2 * 1024 * 1024;

    public function __construct(
        private readonly DeviceRepository $devices,
        private readonly UserRepository $users,
        private readonly ConversationRepository $conversations,
        private readonly MessageRepository $messages,
        private readonly TransparencyLog $log,
        private readonly EventBus $events,
        private readonly ChatService $chat,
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
        $users = $this->users->findManyByUsername(array_values(array_unique(array_map(static fn ($u) => strtolower(trim((string) $u)), $usernames))));
        if ($users === []) {
            throw new HttpError(404, 'Some of those people do not exist.');
        }
        $devices = $this->devices->forUsers(array_column($users, 'id'));
        $claimed = $this->devices->claimKeyPackages(array_column($devices, 'id'), $userId);

        foreach ($devices as &$device) {
            $device['key_package'] = isset($claimed[$device['id']]) ? base64_encode($claimed[$device['id']]) : null;
            unset($device['packages']);
        }

        return ['users' => $users, 'devices' => $devices];
    }

    /**
     * Create an MLS conversation. The creator has already built the group locally and
     * committed the first members; we store the Welcome for each added device and the
     * commit as the first entry of the transcript.
     *
     * @param list<string>          $usernames
     * @param array<int|string, string> $welcomes device row id => base64 Welcome
     * @return array<string, mixed>
     */
    public function create(int $userId, string $deviceId, string $kind, array $usernames, ?string $title, string $groupId, string $commit, array $welcomes): array
    {
        $device = $this->requireDevice($userId, $deviceId);
        if (!in_array($kind, ['direct', 'group'], true)) {
            throw new HttpError(422, 'Unknown conversation kind.');
        }
        if (preg_match('/^[0-9a-f]{32}$/', $groupId) !== 1) {
            throw new HttpError(422, 'Malformed group id.');
        }
        $usernames = array_values(array_unique(array_map(static fn ($u) => strtolower(trim((string) $u)), $usernames)));
        $others = $this->users->findManyByUsername($usernames);
        if ($usernames === [] || count($others) !== count($usernames)) {
            throw new HttpError(404, 'Some of those people do not exist.');
        }
        $otherIds = array_column($others, 'id');
        if (in_array($userId, $otherIds, true)) {
            throw new HttpError(422, "You don't need to add yourself.");
        }
        if ($kind === 'direct') {
            if (count($otherIds) !== 1) {
                throw new HttpError(422, 'A direct conversation has exactly two people.');
            }
            $title = null;
            if (($existing = $this->conversations->findDirectId($userId, $otherIds[0])) !== null) {
                return ['conversation' => $this->chat->conversation($userId, $existing), 'created' => false];
            }
        } else {
            $title = trim((string) $title);
            if ($title === '' || mb_strlen($title) > 64) {
                throw new HttpError(422, 'Groups need a name of up to 64 characters.');
            }
        }

        $memberIds = [$userId, ...$otherIds];
        $welcomeRows = $this->validateWelcomes($welcomes, $memberIds, $device['id']);
        $commitRaw = self::blob($commit, 'commit');

        $id = $this->conversations->transaction(function () use ($kind, $title, $userId, $memberIds, $groupId, $welcomeRows, $device, $commitRaw): int {
            $id = $this->conversations->createMls($kind, $title, $userId, $memberIds, $groupId);
            $this->conversations->storeWelcomes($id, 1, $welcomeRows);
            $this->conversations->addDevices($id, [$device['id'], ...array_keys($welcomeRows)], 1);
            // The founding commit is made in epoch 0, before anyone else exists; members learn
            // the group from their Welcome, so nobody needs to replay it.
            $this->messages->createMls($id, 0, $userId, $device['id'], 'commit', $commitRaw);

            return $id;
        });
        $this->events->publish($memberIds, 'conversation.created', ['conversation_id' => $id]);

        return ['conversation' => $this->chat->conversation($userId, $id), 'created' => true];
    }

    /**
     * Move a v3 conversation onto MLS. The caller built a fresh group and added every
     * other member's devices; the server records the group, keeps the v3 epochs for the
     * history and refuses v3 traffic from now on. Every member needs at least one device
     * in the new tree, otherwise they would lose the conversation.
     *
     * @param array<int|string, string> $welcomes device row id => Welcome
     * @return array<string, mixed>
     */
    public function migrate(int $userId, string $deviceId, int $conversationId, int $epoch, string $groupId, string $commit, array $welcomes): array
    {
        $device = $this->requireDevice($userId, $deviceId);
        $conversation = $this->conversations->find($conversationId);
        if ($conversation === null || !$this->conversations->isMember($conversationId, $userId)) {
            throw new HttpError(404, 'Conversation not found.');
        }
        if (preg_match('/^[0-9a-f]{32}$/', $groupId) !== 1) {
            throw new HttpError(422, 'Malformed group id.');
        }
        if ($conversation['protocol'] === 'mls' && $groupId === $this->chat->conversation($userId, $conversationId)['group_id']) {
            throw new HttpError(409, 'That is the group this conversation already runs on.');
        }
        $memberIds = $this->conversations->memberIds($conversationId);
        $commitRaw = self::blob($commit, 'commit');
        // Re-keying an MLS conversation builds a fresh tree, so devices already in the old
        // one are not "already in the tree" for this purpose.
        $welcomeRows = $this->validateWelcomes($welcomes, $memberIds, $device['id']);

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

        try {
            $wasMls = $conversation['protocol'] === 'mls';
            [$newEpoch, $row] = $this->conversations->transaction(function () use ($conversationId, $epoch, $groupId, $userId, $device, $welcomeRows, $commitRaw, $wasMls): array {
                $newEpoch = $wasMls
                    ? $this->conversations->rekeyMls($conversationId, $epoch, $groupId, $userId)
                    : $this->conversations->convertToMls($conversationId, $epoch, $groupId, $userId);
                $inTree = [$device['id'], ...array_keys($welcomeRows)];
                $this->conversations->storeWelcomes($conversationId, $newEpoch, $welcomeRows);
                // Devices of the old tree that got no Welcome are out; their owner's open
                // session adds them back like any other new device.
                $left = array_values(array_diff(array_column($this->conversations->devicesIn($conversationId), 'id'), $inTree));
                $this->conversations->removeDevices($conversationId, $left, $newEpoch);
                // A Welcome they never fetched opened the old group, which is gone now.
                foreach ($left as $gone) {
                    $this->conversations->deleteWelcome($conversationId, (int) $gone);
                }
                $this->conversations->addDevices($conversationId, $inTree, $newEpoch);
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
        $owners = array_map('intval', array_column(array_filter($this->devices->forUsers($memberIds), static fn (array $d) => isset($welcomeRows[$d['id']])), 'user_id'));
        $this->events->publish(array_values(array_unique($owners)), 'mls.welcome', ['conversation_id' => $conversationId]);

        return ['message' => $envelope, 'conversation' => $this->chat->conversation($userId, $conversationId)];
    }

    /**
     * Append a commit. Must be for the conversation's current epoch; advances it.
     *
     * @param array<int|string, string> $welcomes device row id => base64 Welcome, for devices this commit adds
     * @param list<string>          $addUsernames
     * @param list<string>          $removeUsernames
     * @param list<int>             $removeDevices  device row ids this commit drops from the tree
     * @return array<string, mixed>
     */
    public function commit(int $userId, string $deviceId, int $conversationId, int $epoch, string $commit, array $welcomes, array $addUsernames, array $removeUsernames, array $removeDevices = []): array
    {
        $device = $this->requireDevice($userId, $deviceId);
        $conversation = $this->requireMlsMembership($userId, $conversationId);
        $memberIds = $this->conversations->memberIds($conversationId);
        $commitRaw = self::blob($commit, 'commit');

        $addIds = [];
        if ($addUsernames !== []) {
            if ($conversation['kind'] !== 'group') {
                throw new HttpError(422, 'People can only be added to groups.');
            }
            $added = $this->users->findManyByUsername(array_map(static fn ($u) => strtolower(trim((string) $u)), $addUsernames));
            $addIds = array_values(array_diff(array_column($added, 'id'), $memberIds));
            if (count($added) !== count($addUsernames)) {
                throw new HttpError(422, 'Pick people who exist.');
            }
        }
        $removeIds = [];
        if ($removeUsernames !== []) {
            $removed = $this->users->findManyByUsername(array_map(static fn ($u) => strtolower(trim((string) $u)), $removeUsernames));
            $removeIds = array_values(array_intersect(array_column($removed, 'id'), $memberIds));
        }
        $welcomeRows = $this->validateWelcomes($welcomes, [...$memberIds, ...$addIds], $device['id'], $conversationId);

        // A commit may drop devices that are stale (revoked, or their owner left), devices
        // of the people it removes, and the committer's own other devices. Nothing else.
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
        foreach ($removeDevices as $id) {
            if (!isset($droppable[$id])) {
                throw new HttpError(422, 'That device cannot be removed by this commit.');
            }
        }
        foreach ($inTree as $d) {
            if (in_array($d['user_id'], $removeIds, true)) {
                $removeDevices[] = $d['id'];
            }
        }

        try {
            [$newEpoch, $row] = $this->conversations->transaction(function () use ($conversationId, $epoch, $addIds, $removeIds, $welcomeRows, $removeDevices, $userId, $device, $commitRaw): array {
                $newEpoch = $this->conversations->advanceMlsEpoch($conversationId, $epoch, $addIds, $removeIds);
                $this->conversations->storeWelcomes($conversationId, $newEpoch, $welcomeRows);
                $this->conversations->addDevices($conversationId, array_keys($welcomeRows), $newEpoch);
                $this->conversations->removeDevices($conversationId, array_values(array_unique($removeDevices)), $newEpoch);
                $row = $this->messages->createMls($conversationId, $epoch, $userId, $device['id'], 'commit', $commitRaw);
                // Sending stays blocked until every stale device is out of the tree.
                $this->conversations->setRotationRequired($conversationId, $this->conversations->staleDevices($conversationId) !== []);

                return [$newEpoch, $row];
            });
        } catch (\DomainException $e) {
            throw new HttpError(409, $e->getMessage());
        }

        $envelope = MessageRepository::envelope($row);
        $this->events->publish([...$memberIds, ...$addIds], 'message.created', ['message' => $envelope]);
        if ($welcomeRows !== []) {
            // Whoever owns a welcomed device needs to know, including a member whose new
            // device was just added; "new member" is not the same set.
            $owners = array_column(array_filter($this->devices->forUsers([...$memberIds, ...$addIds]), static fn (array $d) => isset($welcomeRows[$d['id']])), 'user_id');
            $this->events->publish(array_values(array_unique($owners)), 'mls.welcome', ['conversation_id' => $conversationId]);
        }
        $this->events->publish([...$memberIds, ...$addIds], 'conversation.updated', ['conversation_id' => $conversationId, 'epoch' => $newEpoch]);
        foreach ($removeIds as $removedId) {
            $this->events->publish([$removedId], 'conversation.left', ['conversation_id' => $conversationId]);
        }

        return ['message' => $envelope, 'conversation' => $this->chat->conversation($userId, $conversationId)];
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
        $row = $this->messages->createMls($conversationId, $epoch, $userId, $device['id'], 'message', self::blob($message, 'message'));
        $this->conversations->markRead($conversationId, $userId, (int) $row['id']);

        $envelope = MessageRepository::envelope($row);
        $this->events->publish($this->conversations->memberIds($conversationId), 'message.created', ['message' => $envelope]);

        return ['message' => $envelope];
    }

    /** What a sealed tag authenticates: the group, the epoch and the exact blob. */
    public static function sealedMessage(int $conversationId, int $epoch, string $message): string
    {
        return "ams:sealed:v1:{$conversationId}:{$epoch}:{$message}";
    }

    /**
     * Members derive the epoch's delivery key from the MLS exporter and the first one
     * to reach the epoch registers it here. The server can verify sealed tags with it
     * and nothing else: it is not a message key and does not come from one.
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
        if (!$this->conversations->setDeliveryKey($conversationId, $epoch, $raw)) {
            // Another member registered a different key. Everyone derives the same value
            // from the group, so one of them is not running the group this server sees.
            throw new HttpError(409, 'Another member registered a different delivery key for this epoch.');
        }

        return ['epoch' => $epoch, 'sealed' => true];
    }

    /**
     * Sealed sender: store an MLS message without knowing who in the group sent it.
     * The route has no session; the tag is HMAC(delivery key, group:epoch:blob), so
     * only a member of this epoch can produce it, and the same blob cannot be posted
     * twice. Recipients learn the sender from the MLS credential inside the blob.
     *
     * @return array<string, mixed> the stored envelope
     */
    public function sendSealed(int $conversationId, int $epoch, string $message, string $tag): array
    {
        $conversation = $this->conversations->find($conversationId);
        $key = $this->conversations->deliveryKey($conversationId, $epoch);
        // One answer for "no such group", "not MLS" and "no key yet": a stranger learns nothing.
        if ($conversation === null || ($conversation['protocol'] ?? 'v3') !== 'mls' || $key === null) {
            throw new HttpError(404, 'Conversation not found.');
        }
        $rawTag = base64_decode($tag, true);
        if ($rawTag === false || strlen($rawTag) !== SODIUM_CRYPTO_AUTH_BYTES
            || !sodium_crypto_auth_verify($rawTag, self::sealedMessage($conversationId, $epoch, $message), $key)) {
            throw new HttpError(403, 'The delivery tag does not match this group and epoch.');
        }
        if ($epoch !== (int) $conversation['current_epoch']) {
            throw new HttpError(409, 'The group moved to a new epoch. Process pending commits and try again.');
        }
        if ((int) $conversation['rotation_required'] === 1) {
            throw new HttpError(409, 'A revoked or departed device is still in the group: remove it with a commit before sending.');
        }

        try {
            $row = $this->messages->createSealed($conversationId, $epoch, self::blob($message, 'message'), $rawTag);
        } catch (\PDOException $e) {
            if ((string) $e->getCode() === '23000') {
                throw new HttpError(409, 'That message was already delivered.');
            }
            throw $e;
        }

        $envelope = MessageRepository::envelope($row);
        $this->events->publish($this->conversations->memberIds($conversationId), 'message.created', ['message' => $envelope]);

        return ['message' => $envelope];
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

            return $affected;
        });
        foreach ($affected as $conversationId) {
            $this->events->publish($this->conversations->memberIds($conversationId), 'conversation.updated', ['conversation_id' => $conversationId]);
        }
        $this->events->publish([$userId], 'device.revoked', ['device' => ['id' => $device['id'], 'device_id' => $deviceId]]);

        return $affected;
    }

    /**
     * Encrypted history from one of my devices to another. The blob is sealed in the
     * browser to the account's X25519 key; the server checks only that both devices
     * are mine and that I am in the conversation.
     */
    public function pushSync(int $userId, string $fromDeviceId, int $toDeviceRow, int $conversationId, string $blob): void
    {
        $from = $this->requireDevice($userId, $fromDeviceId);
        $to = $this->devices->findById($toDeviceRow);
        if ($to === null || $to['user_id'] !== $userId || $to['id'] === $from['id']) {
            throw new HttpError(422, 'History can only be handed to another one of your own devices.');
        }
        $this->requireMlsMembership($userId, $conversationId);
        $this->devices->storeSync($to['id'], $from['id'], $conversationId, self::blob($blob, 'sync'));
        $this->events->publish([$userId], 'device.sync', ['device' => $to['id'], 'conversation_id' => $conversationId]);
    }

    /** @return list<array<string, mixed>> blobs waiting for this device; each is handed out once */
    public function pullSync(int $userId, string $deviceId): array
    {
        $device = $this->requireDevice($userId, $deviceId);

        return $this->devices->takeSync($device['id']);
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
