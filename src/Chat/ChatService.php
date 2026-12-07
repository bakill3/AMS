<?php

declare(strict_types=1);

namespace Deost\Ams\Chat;

use Deost\Ams\Crypto\Protocol;
use Deost\Ams\Entropy\EntropyPool;
use Deost\Ams\Http\HttpError;
use Deost\Ams\Realtime\EventBus;
use Deost\Ams\Repository\AttachmentRepository;
use Deost\Ams\Repository\CommunityRepository;
use Deost\Ams\Repository\ConversationRepository;
use Deost\Ams\Repository\DeviceRepository;
use Deost\Ams\Repository\MessageRepository;
use Deost\Ams\Repository\UserRepository;

/**
 * The application core. With end-to-end encryption it is a careful *relay*: it checks
 * who may do what, validates envelope shapes, verifies Ed25519 signatures, and stores
 * and fans out ciphertext. It never sees a plaintext or a conversation key.
 */
final class ChatService
{
    public const MAX_GROUP_MEMBERS = 50;
    public const MAX_CIPHERTEXT = 65536 + 16;
    public const MAX_ATTACHMENT = 10 * 1024 * 1024;
    /** Large files travel as sealed 1 MiB chunks (each nonce ‖ ciphertext ‖ tag). */
    public const CHUNK_PLAIN = 1024 * 1024;
    public const CHUNK_SEALED = self::CHUNK_PLAIN + Protocol::NONCE_BYTES + 16;
    public const MAX_CHUNKS = 2048; // 2 GiB
    public const MAX_PENDING_UPLOADS = 3;
    public const PENDING_UPLOAD_TTL = 86400;

    public function __construct(
        private readonly UserRepository $users,
        private readonly ConversationRepository $conversations,
        private readonly MessageRepository $messages,
        private readonly AttachmentRepository $attachments,
        private readonly EntropyPool $entropy,
        private readonly EventBus $events,
        private readonly DeviceRepository $devices,
        private readonly int $rotateEveryMessages = 500,
        private readonly int $rotateEverySeconds = 7 * 86400,
        private readonly ?CommunityRepository $communities = null,
        private readonly LegacyProtocol $legacy = LegacyProtocol::Allow,
    ) {
    }

    /** @return list<array<string, mixed>> */
    public function inbox(int $userId): array
    {
        return array_map(fn (array $row) => $this->present($row, $userId), $this->conversations->inbox($userId));
    }

    /** @return array<string, mixed> */
    public function conversation(int $userId, int $conversationId): array
    {
        $rows = $this->conversations->inbox($userId, $conversationId);
        if ($rows === []) {
            throw new HttpError(404, 'Conversation not found.');
        }

        return $this->present($rows[0], $userId);
    }

    /**
     * Create a direct or group conversation. The browser has already generated the
     * key (mixing the drawn noise with its own randomness) and sealed it to everyone.
     *
     * @param list<string>          $usernames  the other members
     * @param array<string, string> $sealedKeys user id => base64 sealed key (including the creator)
     * @return array{conversation: array<string, mixed>, created: bool}
     */
    public function create(int $userId, string $kind, array $usernames, ?string $title, string $drawId, array $sealedKeys): array
    {
        if (!in_array($kind, ['direct', 'group'], true)) {
            throw new HttpError(422, 'Unknown conversation kind.');
        }

        $usernames = array_values(array_unique(array_map(static fn ($u) => strtolower(trim((string) $u)), $usernames)));
        $others = $this->users->findManyByUsername($usernames);
        if (count($others) !== count($usernames) || $usernames === []) {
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
                return ['conversation' => $this->conversation($userId, $existing), 'created' => false];
            }
        } else {
            $title = trim((string) $title);
            if ($title === '' || mb_strlen($title) > 64) {
                throw new HttpError(422, 'Groups need a name of up to 64 characters.');
            }
            if (count($otherIds) + 1 > self::MAX_GROUP_MEMBERS) {
                throw new HttpError(422, 'Groups are limited to ' . self::MAX_GROUP_MEMBERS . ' members.');
            }
        }

        $memberIds = [$userId, ...$otherIds];
        if (!$this->legacy->allowsCreate()) {
            throw new HttpError(409, 'This server no longer starts legacy v3 conversations. Everyone involved needs to sign in once so their browser registers an MLS device.');
        }
        $this->refuseDowngrade($memberIds);
        $sealed = $this->validateSealedKeys($sealedKeys, $memberIds);
        $entropy = $this->claimDraw($drawId, $userId);

        $id = $this->conversations->create($kind, $title, $userId, $memberIds, $sealed, $entropy);
        $this->events->publish($memberIds, 'conversation.created', ['conversation_id' => $id]);

        return ['conversation' => $this->conversation($userId, $id), 'created' => true];
    }

    /**
     * Start a new key epoch: after someone left, on a schedule, or to add members.
     *
     * @param array<string, string> $sealedKeys
     * @param list<string>          $addUsernames
     * @return array<string, mixed>
     */
    public function rotate(int $userId, int $conversationId, int $expectedEpoch, string $drawId, array $sealedKeys, array $addUsernames = []): array
    {
        $conversation = $this->requireV3($userId, $conversationId);
        $memberIds = $this->conversations->memberIds($conversationId);

        $newIds = [];
        if ($addUsernames !== []) {
            if ($conversation['kind'] !== 'group') {
                throw new HttpError(422, 'People can only be added to groups.');
            }
            $added = $this->users->findManyByUsername(array_map(static fn ($u) => strtolower(trim((string) $u)), $addUsernames));
            $newIds = array_values(array_diff(array_column($added, 'id'), $memberIds));
            if ($newIds === [] || count($added) !== count($addUsernames)) {
                throw new HttpError(422, 'Pick people who exist and are not already in the group.');
            }
            if (count($memberIds) + count($newIds) > self::MAX_GROUP_MEMBERS) {
                throw new HttpError(422, 'Groups are limited to ' . self::MAX_GROUP_MEMBERS . ' members.');
            }
        }

        $sealed = $this->validateSealedKeys($sealedKeys, [...$memberIds, ...$newIds]);
        $entropy = $this->claimDraw($drawId, $userId);

        try {
            $epoch = $this->conversations->rotate($conversationId, $expectedEpoch, $userId, $sealed, $newIds, $entropy);
        } catch (\DomainException $e) {
            throw new HttpError(409, $e->getMessage());
        }

        $this->events->publish([...$memberIds, ...$newIds], 'conversation.updated', ['conversation_id' => $conversationId, 'epoch' => $epoch]);

        return $this->conversation($userId, $conversationId);
    }

    public function leave(int $userId, int $conversationId): void
    {
        $conversation = $this->requireMembership($userId, $conversationId);
        if ($conversation['kind'] !== 'group') {
            throw new HttpError(422, 'You can only leave groups.');
        }

        $this->conversations->removeMember($conversationId, $userId);
        $this->events->publish($this->conversations->memberIds($conversationId), 'conversation.updated', ['conversation_id' => $conversationId]);
        $this->events->publish([$userId], 'conversation.left', ['conversation_id' => $conversationId]);
    }

    /**
     * Store and relay a client-encrypted, client-signed message.
     *
     * @return array<string, mixed> the stored envelope
     */
    public function send(int $userId, int $conversationId, int $epoch, int $counter, string $nonce, string $ciphertext, string $signature): array
    {
        $conversation = $this->requireV3($userId, $conversationId);

        if ((int) $conversation['rotation_required'] === 1) {
            throw new HttpError(409, 'Someone left this group: the key must be rotated before sending.');
        }
        if ($epoch !== (int) $conversation['current_epoch']) {
            throw new HttpError(409, 'The conversation key changed. Reload and try again.');
        }
        if (strlen($nonce) !== Protocol::NONCE_BYTES || strlen($signature) !== Protocol::SIGNATURE_BYTES) {
            throw new HttpError(422, 'Malformed message envelope.');
        }
        if (strlen($ciphertext) < 256 + 16 || strlen($ciphertext) > self::MAX_CIPHERTEXT) {
            throw new HttpError(422, 'Ciphertext has an invalid size.');
        }

        if ($counter !== $this->messages->nextCounter($conversationId, $epoch, $userId)) {
            throw new HttpError(409, 'Message counter out of sequence. Reload and try again.');
        }

        $sender = $this->users->findById($userId) ?? throw new HttpError(401, 'Unknown sender.');
        if (!Protocol::verifySignature($conversationId, $epoch, $userId, $counter, $nonce, $ciphertext, $signature, base64_decode($sender['sign_public']))) {
            throw new HttpError(422, 'The message signature does not verify.');
        }

        try {
            $row = $this->messages->create($conversationId, $epoch, $userId, $counter, $nonce, $ciphertext, $signature);
        } catch (\PDOException $e) {
            // Two tabs of the same account raced; the unique key caught it.
            if ($e->getCode() === '23000') {
                throw new HttpError(409, 'Message counter out of sequence. Reload and try again.');
            }
            throw $e;
        }
        $this->conversations->markRead($conversationId, $userId, (int) $row['id']);

        $envelope = MessageRepository::envelope($row);
        $this->events->publish($this->conversations->memberIds($conversationId), 'message.created', ['message' => $envelope]);

        return $envelope;
    }

    /**
     * @return array{messages: list<array<string, mixed>>, has_more: bool}
     */
    public function history(int $userId, int $conversationId, ?int $beforeId, ?int $afterId, int $limit = 50): array
    {
        $this->requireMembership($userId, $conversationId);
        $limit = max(1, min($limit, 200));
        $joinedEpoch = $this->joinedEpoch($userId, $conversationId);

        $rows = $afterId !== null
            ? $this->messages->after($conversationId, $afterId, $limit)
            : $this->messages->latest($conversationId, $limit + 1, $beforeId);

        $hasMore = false;
        if ($afterId === null && count($rows) > $limit) {
            $hasMore = true;
            array_shift($rows);
        }

        // Members only receive messages from epochs whose key was sealed to them.
        $rows = array_values(array_filter($rows, static fn (array $r) => (int) $r['epoch'] >= $joinedEpoch));

        return ['messages' => array_map(MessageRepository::envelope(...), $rows), 'has_more' => $hasMore];
    }

    public function markRead(int $userId, int $conversationId, int $messageId): void
    {
        $this->requireMembership($userId, $conversationId);

        if ($this->conversations->markRead($conversationId, $userId, $messageId)) {
            $this->events->publish(
                $this->conversations->memberIds($conversationId),
                'read',
                ['conversation_id' => $conversationId, 'user_id' => $userId, 'message_id' => $messageId],
            );
        }
    }

    public function typing(int $userId, int $conversationId): void
    {
        $this->requireMembership($userId, $conversationId);
        $others = array_values(array_diff($this->conversations->memberIds($conversationId), [$userId]));

        $this->events->publish($others, 'typing', ['conversation_id' => $conversationId, 'user_id' => $userId]);
    }

    public function uploadAttachment(int $userId, int $conversationId, string $attachmentId, string $blob): void
    {
        $this->requireMembership($userId, $conversationId);

        if (preg_match('/^[0-9a-f]{32}$/', $attachmentId) !== 1) {
            throw new HttpError(422, 'Invalid attachment id.');
        }
        if (strlen($blob) <= Protocol::NONCE_BYTES + 16 || strlen($blob) > self::MAX_ATTACHMENT + Protocol::NONCE_BYTES + 16) {
            throw new HttpError(422, 'Attachments are limited to 10 MB.');
        }
        if ($this->attachments->exists($attachmentId)) {
            throw new HttpError(409, 'That attachment id is already in use.');
        }

        $this->attachments->store($attachmentId, $conversationId, $userId, $blob);
    }

    /** @return string path to the encrypted blob */
    public function attachmentPath(int $userId, string $attachmentId): string
    {
        $attachment = $this->readableAttachment($userId, $attachmentId);
        if ($attachment['chunks'] !== null) {
            throw new HttpError(404, 'Attachment not found.');
        }

        return $this->attachments->path($attachmentId);
    }

    /**
     * Start (or look up, to resume) a chunked upload. Only MLS conversations take them:
     * the per-file key travels inside an MLS message.
     *
     * @return array{id: string, chunks: int, received: list<int>, complete: bool}
     */
    public function startUpload(int $userId, int $conversationId, string $attachmentId, int $chunks): array
    {
        $conversation = $this->requireMembership($userId, $conversationId);
        if (($conversation['protocol'] ?? 'v3') !== 'mls') {
            throw new HttpError(422, 'Large files need an MLS conversation.');
        }
        if (preg_match('/^[0-9a-f]{32}$/', $attachmentId) !== 1) {
            throw new HttpError(422, 'Invalid attachment id.');
        }
        if ($chunks < 1 || $chunks > self::MAX_CHUNKS) {
            throw new HttpError(422, 'Files are limited to ' . (self::MAX_CHUNKS * self::CHUNK_PLAIN >> 30) . ' GB.');
        }
        $this->attachments->pruneIncomplete(self::PENDING_UPLOAD_TTL);
        $existing = $this->attachments->find($attachmentId);
        if ($existing !== null) {
            if ($existing['uploader_id'] !== $userId || $existing['conversation_id'] !== $conversationId || $existing['chunks'] !== $chunks) {
                throw new HttpError(409, 'That attachment id is already in use.');
            }

            return $this->uploadStatus($userId, $attachmentId);
        }
        if ($this->attachments->countIncomplete($userId) >= self::MAX_PENDING_UPLOADS) {
            throw new HttpError(429, 'Finish or discard your other uploads first.');
        }
        $this->attachments->createChunked($attachmentId, $conversationId, $userId, $chunks);

        return ['id' => $attachmentId, 'chunks' => $chunks, 'received' => [], 'complete' => false];
    }

    /** @return array{id: string, chunks: int, received: list<int>, complete: bool} */
    public function uploadStatus(int $userId, string $attachmentId): array
    {
        $upload = $this->ownUpload($userId, $attachmentId);

        return ['id' => $attachmentId, 'chunks' => (int) $upload['chunks'], 'received' => $this->attachments->receivedChunks($attachmentId), 'complete' => $upload['complete']];
    }

    /**
     * Store one chunk. Every chunk but the last is exactly CHUNK_SEALED bytes, so the
     * server can check sizes without reading anything inside them.
     */
    public function uploadChunk(int $userId, string $attachmentId, int $index, string $blob): void
    {
        $upload = $this->ownUpload($userId, $attachmentId);
        if ($upload['complete']) {
            throw new HttpError(409, 'This upload is already complete.');
        }
        $chunks = (int) $upload['chunks'];
        if ($index < 0 || $index >= $chunks) {
            throw new HttpError(422, 'No such chunk.');
        }
        $size = strlen($blob);
        $last = $index === $chunks - 1;
        if ($last ? ($size <= Protocol::NONCE_BYTES + 16 || $size > self::CHUNK_SEALED) : $size !== self::CHUNK_SEALED) {
            throw new HttpError(422, 'That chunk has the wrong size.');
        }
        $this->attachments->storeChunk($attachmentId, $index, $blob);
    }

    public function completeUpload(int $userId, string $attachmentId): void
    {
        $upload = $this->ownUpload($userId, $attachmentId);
        if ($upload['complete']) {
            return;
        }
        if (count($this->attachments->receivedChunks($attachmentId)) !== $upload['chunks']) {
            throw new HttpError(409, 'Some chunks are still missing.');
        }
        $this->attachments->markComplete($attachmentId);
    }

    /** @return string path to one sealed chunk of a finished upload */
    public function chunkPath(int $userId, string $attachmentId, int $index): string
    {
        $attachment = $this->readableAttachment($userId, $attachmentId);
        if ($attachment['chunks'] === null || !$attachment['complete'] || $index < 0 || $index >= $attachment['chunks']) {
            throw new HttpError(404, 'Attachment not found.');
        }

        return $this->attachments->chunkPath($attachmentId, $index);
    }

    /** @return array{id: string, conversation_id: int, uploader_id: int, bytes: int, chunks: int|null, complete: bool} */
    private function readableAttachment(int $userId, string $attachmentId): array
    {
        $attachment = preg_match('/^[0-9a-f]{32}$/', $attachmentId) === 1 ? $this->attachments->find($attachmentId) : null;
        if ($attachment === null || !$this->conversations->isMember($attachment['conversation_id'], $userId)) {
            throw new HttpError(404, 'Attachment not found.');
        }

        return $attachment;
    }

    /**
     * A chunked upload of mine, in a conversation I am still in.
     *
     * @return array{id: string, conversation_id: int, uploader_id: int, bytes: int, chunks: int|null, complete: bool}
     */
    private function ownUpload(int $userId, string $attachmentId): array
    {
        $upload = $this->readableAttachment($userId, $attachmentId);
        if ($upload['uploader_id'] !== $userId || $upload['chunks'] === null) {
            throw new HttpError(404, 'Upload not found.');
        }

        return $upload;
    }

    /** @return array<string, mixed> */
    /**
     * A conversation keeps the protocol it was created with. A v3 envelope posted to an
     * MLS conversation is a downgrade, whoever sends it, so it is refused here rather
     * than left to clients to notice.
     *
     * @return array<string, mixed>
     */
    private function requireV3(int $userId, int $conversationId): array
    {
        $conversation = $this->requireMembership($userId, $conversationId);
        if (($conversation['protocol'] ?? 'v3') !== 'v3') {
            throw new HttpError(422, 'This conversation uses MLS; legacy envelopes are not accepted.');
        }
        // 403, not 409: the client retries a 409 after reloading, which cannot help here.
        if (!$this->legacy->allowsWrite()) {
            throw new HttpError(403, 'Legacy v3 conversations are read-only on this server. Upgrade the conversation to MLS from its key panel.');
        }

        return $conversation;
    }

    /**
     * v3 is only for people who cannot run MLS. When everyone involved has a registered
     * device, a v3 conversation would be a downgrade, so the server refuses to create it.
     * Clients see the same device bindings in the transparency log, which is what stops
     * a server from pretending nobody has a device.
     *
     * @param list<int> $memberIds
     */
    private function refuseDowngrade(array $memberIds): void
    {
        $withDevice = array_unique(array_column($this->devices->forUsers($memberIds), 'user_id'));
        if (count($withDevice) === count($memberIds)) {
            throw new HttpError(409, 'Everyone here has an MLS device; start this conversation with MLS instead.');
        }
    }

    /** @return array<string, mixed> */
    private function requireMembership(int $userId, int $conversationId): array
    {
        $conversation = $this->conversations->find($conversationId);
        if ($conversation === null || !$this->conversations->isMember($conversationId, $userId)) {
            throw new HttpError(404, 'Conversation not found.');
        }

        return $conversation;
    }

    private function joinedEpoch(int $userId, int $conversationId): int
    {
        foreach ($this->conversations->members($conversationId) as $member) {
            if ($member['id'] === $userId) {
                return $member['joined_epoch'];
            }
        }

        return PHP_INT_MAX;
    }

    /** @return array{source: string, serial: int|null, index: int|null} */
    private function claimDraw(string $drawId, int $userId): array
    {
        return $this->entropy->claim($drawId, $userId)
            ?? throw new HttpError(422, 'That entropy draw expired or was already used. Please try again.');
    }

    /**
     * @param array<array-key, mixed> $sealedKeys
     * @param list<int>                $memberIds
     * @return array<int, string>
     */
    private function validateSealedKeys(array $sealedKeys, array $memberIds): array
    {
        $out = [];
        foreach ($sealedKeys as $userId => $b64) {
            $raw = is_string($b64) ? base64_decode($b64, true) : false;
            if ($raw === false || strlen($raw) !== Protocol::SEALED_KEY_BYTES) {
                throw new HttpError(422, 'Malformed sealed key.');
            }
            $out[(int) $userId] = $raw;
        }

        $expected = $memberIds;
        $given = array_keys($out);
        sort($expected);
        sort($given);
        if ($expected !== $given) {
            throw new HttpError(422, 'The key must be sealed to exactly the members of the conversation.');
        }

        return $out;
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function present(array $row, int $userId): array
    {
        $id = (int) $row['id'];
        $keys = $this->conversations->keysFor($id, $userId);
        $currentEpoch = (int) $row['current_epoch'];
        $rotationDue = $this->rotationDue($row, $keys);
        $remote = $this->remoteSide($id);
        $isMls = ($row['protocol'] ?? 'v3') === 'mls';

        return [
            'id' => $id,
            'kind' => $row['kind'],
            'protocol' => $row['protocol'] ?? 'v3',
            'v3_epochs' => (int) ($row['v3_epochs'] ?? 0),
            'group_id' => $row['protocol'] === 'mls' && str_starts_with((string) $row['mls_source'], 'mls:') ? substr((string) $row['mls_source'], 4) : null,
            // The epoch the current group started at: creating it, converting from v3 and
            // moving to another suite all start a group whose own epoch is 1 there.
            'group_since' => $row['protocol'] === 'mls' && $row['mls_since'] !== null ? (int) $row['mls_since'] : null,
            'title' => $row['title'],
            'created_by' => (int) $row['created_by'],
            'current_epoch' => $currentEpoch,
            'next_counter' => $this->messages->nextCounter($id, $currentEpoch, $userId),
            'rotation_required' => (int) $row['rotation_required'] === 1,
            'rotation_due' => $rotationDue,
            'sealed' => (int) ($row['sealed'] ?? 0) === 1,
            'members' => $this->conversations->members($id),
            'devices' => $isMls ? $this->conversations->devicesIn($id) : [],
            // Every local device that has been in the tree, with epochs and binding signatures, so
            // clients can refuse a commit that adds a leaf nobody announced (public/assets/admission.js).
            'device_ledger' => $isMls ? $this->conversations->deviceLedger($id) : [],
            'stale_devices' => $isMls ? [...$this->conversations->staleDevices($id), ...$remote['stale']] : [],
            // Conversations that span servers: where it is hosted, and who lives elsewhere.
            'origin_host' => $row['origin_host'] ?? null,
            'conversation_uid' => $row['conversation_uid'] ?? null,
            // Community conversations; in a broadcast one only these people post, which each
            // member's client enforces against the MLS-authenticated sender.
            'community_id' => isset($row['community_id']) ? (int) $row['community_id'] : null,
            'broadcast' => (int) ($row['broadcast'] ?? 0) === 1,
            'admins' => isset($row['community_id']) && $this->communities !== null ? $this->communities->adminIds((int) $row['community_id']) : [],
            'remote_members' => $remote['members'],
            'keys' => $keys,
            'last_message' => self::lastMessage($row),
            'unread' => (int) $row['unread'],
            'created_at' => (new \DateTimeImmutable($row['created_at'], new \DateTimeZone('UTC')))->format('Y-m-d\TH:i:s.v\Z'),
        ];
    }

    /**
     * A conversation is due for a new epoch when a commit is required, or the current
     * epoch is older or has carried more messages than the configured limits.
     *
     * @param array<string, mixed>                  $row
     * @param list<array<string, mixed>> $keys the user's epoch keys, with epoch and created_at
     */
    private function rotationDue(array $row, array $keys): bool
    {
        $currentEpoch = (int) $row['current_epoch'];
        $epochStarted = null;
        foreach ($keys as $key) {
            if ($key['epoch'] === $currentEpoch) {
                $epochStarted = strtotime($key['created_at'] . ' UTC');
            }
        }

        return (int) $row['rotation_required'] === 1
            || ($epochStarted !== null && time() - $epochStarted > $this->rotateEverySeconds)
            || $this->messages->countInEpoch((int) $row['id'], $currentEpoch) >= $this->rotateEveryMessages;
    }

    /**
     * The newest message as an envelope, or null when there is none or the user joined
     * after its epoch.
     *
     * @param array<string, mixed> $row
     * @return array<string, mixed>|null
     */
    private static function lastMessage(array $row): ?array
    {
        if ($row['last_id'] === null || (int) $row['last_epoch'] < (int) $row['my_joined_epoch']) {
            return null;
        }

        return MessageRepository::envelope([
            'id' => $row['last_id'],
            'conversation_id' => (int) $row['id'],
            'epoch' => $row['last_epoch'],
            'sender_id' => $row['last_sender_id'],
            'device_id' => $row['last_device_id'],
            'sender_address' => $row['last_sender_address'] ?? null,
            'version' => $row['last_version'],
            'counter' => $row['last_counter'],
            'kind' => $row['last_kind'],
            'nonce' => $row['last_nonce'],
            'ciphertext' => $row['last_ciphertext'],
            'signature' => $row['last_signature'],
            'sealed_tag' => $row['last_sealed_tag'],
            'created_at' => $row['last_created_at'],
        ]);
    }

    /**
     * Members on other servers with the devices they have in the tree, and those of
     * their devices their home server reported revoked (which block sending until a
     * commit drops them, like a local stale device).
     *
     * @return array{members: list<array<string, mixed>>, stale: list<array<string, mixed>>}
     */
    private function remoteSide(int $conversationId): array
    {
        $devices = [];
        $stale = [];
        foreach ($this->conversations->remoteDevices($conversationId) as $d) {
            $devices[$d['address']][] = $d['device_id'];
            if ($d['revoked']) {
                $stale[] = ['id' => $d['address'] . '/' . $d['device_id'], 'device_id' => $d['device_id'], 'username' => explode('@', $d['address'])[0], 'address' => $d['address']];
            }
        }
        $members = [];
        foreach ($this->conversations->remoteMembers($conversationId) as $m) {
            $members[] = $m + ['devices' => $devices[$m['address']] ?? []];
        }

        return ['members' => $members, 'stale' => $stale];
    }
}
