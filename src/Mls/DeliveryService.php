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
        }
        $raw = [];
        foreach ($packages as $b64) {
            $raw[] = self::blob($b64, 'key package');
        }
        $room = self::MAX_KEY_PACKAGES - $this->devices->unclaimedCount($device['id']);
        $raw = array_slice($raw, 0, max(0, $room));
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
     * @param array<string, string> $welcomes device row id => base64 Welcome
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

        $id = $this->conversations->createMls($kind, $title, $userId, $memberIds, $groupId);
        $this->conversations->storeWelcomes($id, 1, $welcomeRows);
        // The founding commit is made in epoch 0, before anyone else exists; members learn
        // the group from their Welcome, so nobody needs to replay it.
        $this->messages->createMls($id, 0, $userId, $device['id'], 'commit', $commitRaw);
        $this->events->publish($memberIds, 'conversation.created', ['conversation_id' => $id]);

        return ['conversation' => $this->chat->conversation($userId, $id), 'created' => true];
    }

    /**
     * Append a commit. Must be for the conversation's current epoch; advances it.
     *
     * @param array<string, string> $welcomes device row id => base64 Welcome, for devices this commit adds
     * @param list<string>          $addUsernames
     * @param list<string>          $removeUsernames
     * @return array<string, mixed>
     */
    public function commit(int $userId, string $deviceId, int $conversationId, int $epoch, string $commit, array $welcomes, array $addUsernames, array $removeUsernames): array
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
        $welcomeRows = $this->validateWelcomes($welcomes, [...$memberIds, ...$addIds], $device['id']);

        try {
            $newEpoch = $this->conversations->advanceMlsEpoch($conversationId, $epoch, $addIds, $removeIds);
        } catch (\DomainException $e) {
            throw new HttpError(409, $e->getMessage());
        }
        $this->conversations->storeWelcomes($conversationId, $newEpoch, $welcomeRows);
        $row = $this->messages->createMls($conversationId, $epoch, $userId, $device['id'], 'commit', $commitRaw);

        $envelope = MessageRepository::envelope($row);
        $this->events->publish([...$memberIds, ...$addIds], 'message.created', ['message' => $envelope]);
        if ($addIds !== []) {
            $this->events->publish($addIds, 'mls.welcome', ['conversation_id' => $conversationId]);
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
        $row = $this->messages->createMls($conversationId, $epoch, $userId, $device['id'], 'message', self::blob($message, 'message'));
        $this->conversations->markRead($conversationId, $userId, (int) $row['id']);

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

    public function revokeDevice(int $userId, string $deviceId): void
    {
        if (!$this->devices->revoke($userId, $deviceId)) {
            throw new HttpError(404, 'Device not found.');
        }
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
    private function validateWelcomes(array $welcomes, array $memberIds, int $senderDeviceId): array
    {
        $allowed = array_flip(array_column($this->devices->forUsers($memberIds), 'id'));
        $out = [];
        foreach ($welcomes as $deviceRowId => $b64) {
            $id = (int) $deviceRowId;
            if (!isset($allowed[$id]) || $id === $senderDeviceId) {
                throw new HttpError(422, 'A welcome was addressed to a device that is not in this conversation.');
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
