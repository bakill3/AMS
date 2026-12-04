<?php

declare(strict_types=1);

namespace Deost\Ams\Community;

use Deost\Ams\Realtime\EventBus;
use Deost\Ams\Http\HttpError;
use Deost\Ams\Repository\CommunityRepository;
use Deost\Ams\Repository\ConversationRepository;
use Deost\Ams\Repository\UserRepository;

/**
 * Communities group people and their conversations. The server keeps who belongs and
 * with which role; the conversations are ordinary MLS groups, so adding someone to a
 * community's channels is a commit made by an admin's browser, and the server only
 * checks that whoever is added belongs to the community.
 */
final class CommunityService
{
    public const MAX_MEMBERS = 500;
    private const ROLES = ['owner', 'admin', 'member'];

    public function __construct(
        private readonly CommunityRepository $communities,
        private readonly ConversationRepository $conversations,
        private readonly UserRepository $users,
        private readonly EventBus $events,
    ) {
    }

    /** @return array<string, mixed> */
    public function create(int $userId, string $title): array
    {
        $title = trim($title);
        if ($title === '' || mb_strlen($title) > 64) {
            throw new HttpError(422, 'Communities need a name of up to 64 characters.');
        }
        $id = $this->communities->create($title, $userId);
        $this->events->publish([$userId], 'community.updated', ['community_id' => $id]);

        return $this->present($id);
    }

    /** @return list<array<string, mixed>> */
    public function listFor(int $userId): array
    {
        return array_map(fn (int $id): array => $this->present($id), $this->communities->idsFor($userId));
    }

    /** @return array<string, mixed> */
    public function get(int $userId, int $communityId): array
    {
        $this->requireRole($userId, $communityId, self::ROLES);

        return $this->present($communityId);
    }

    /**
     * @param list<string> $usernames
     * @return array<string, mixed>
     */
    public function addMembers(int $userId, int $communityId, array $usernames): array
    {
        $this->requireRole($userId, $communityId, ['owner', 'admin']);
        $usernames = array_values(array_unique(array_map('strtolower', $usernames)));
        if ($usernames === []) {
            throw new HttpError(422, 'Name at least one person to add.');
        }
        $found = $this->users->findManyByUsername($usernames);
        if (count($found) !== count($usernames)) {
            throw new HttpError(404, 'Some of those people do not exist.');
        }
        $ids = array_column($found, 'id');
        if (count(array_unique([...$this->communities->memberIds($communityId), ...$ids])) > self::MAX_MEMBERS) {
            throw new HttpError(422, 'A community has at most ' . self::MAX_MEMBERS . ' members.');
        }
        $this->communities->addMembers($communityId, $ids);
        $this->publish($communityId);

        return $this->present($communityId);
    }

    /** @return array<string, mixed> */
    public function setRole(int $userId, int $communityId, string $username, string $role): array
    {
        $this->requireRole($userId, $communityId, ['owner']);
        if (!in_array($role, ['admin', 'member'], true)) {
            throw new HttpError(422, 'A role is admin or member.');
        }
        $target = $this->users->findByUsername(strtolower($username));
        $current = $target === null ? null : $this->communities->roleOf($communityId, (int) $target['id']);
        if ($target === null || $current === null) {
            throw new HttpError(404, 'That person is not in this community.');
        }
        if ($current === 'owner') {
            throw new HttpError(422, 'The owner keeps their role.');
        }
        $this->communities->setRole($communityId, (int) $target['id'], $role);
        $this->publish($communityId, $this->communities->conversationIds($communityId));

        return $this->present($communityId);
    }

    /**
     * Remove someone (an admin removing a member, or anyone removing themselves). They
     * leave every conversation of the community; their devices then count as stale and
     * the next member to send commits them out of each MLS group.
     */
    public function removeMember(int $userId, int $communityId, string $username): void
    {
        $target = $this->users->findByUsername(strtolower($username));
        $targetId = $target === null ? null : (int) $target['id'];
        $self = $targetId === $userId;
        $this->requireRole($userId, $communityId, $self ? self::ROLES : ['owner', 'admin']);
        $role = $targetId === null ? null : $this->communities->roleOf($communityId, $targetId);
        if ($targetId === null || $role === null) {
            throw new HttpError(404, 'That person is not in this community.');
        }
        if ($role === 'owner') {
            throw new HttpError(422, 'The owner cannot leave or be removed.');
        }
        if (!$self && $role === 'admin' && $this->communities->roleOf($communityId, $userId) !== 'owner') {
            throw new HttpError(403, 'Only the owner removes admins.');
        }
        $conversationIds = $this->communities->conversationIds($communityId);
        $this->communities->removeMember($communityId, $targetId);
        foreach ($conversationIds as $cid) {
            if (in_array($targetId, $this->conversations->memberIds($cid), true)) {
                $this->conversations->removeMember($cid, $targetId);
                $this->events->publish($this->conversations->memberIds($cid), 'conversation.updated', ['conversation_id' => $cid]);
                $this->events->publish([$targetId], 'conversation.left', ['conversation_id' => $cid]);
            }
        }
        $this->events->publish([$targetId], 'community.left', ['community_id' => $communityId]);
        $this->publish($communityId);
    }

    /**
     * Rules for a conversation created inside a community: only its owner or admins
     * create one, as a group, and only with people who belong to the community.
     *
     * @param list<int> $memberIds everyone in the new conversation, creator included
     */
    public function checkNewConversation(int $userId, int $communityId, string $kind, array $memberIds): void
    {
        $this->requireRole($userId, $communityId, ['owner', 'admin']);
        if ($kind !== 'group') {
            throw new HttpError(422, 'A community holds groups and channels.');
        }
        if (array_diff($memberIds, $this->communities->memberIds($communityId)) !== []) {
            throw new HttpError(422, 'Everyone in a community conversation must belong to the community.');
        }
    }

    /**
     * Rules for a commit in a community conversation that adds or removes people.
     *
     * @param list<int> $addIds
     */
    public function checkMembershipChange(int $userId, int $communityId, array $addIds): void
    {
        $this->requireRole($userId, $communityId, ['owner', 'admin']);
        if (array_diff($addIds, $this->communities->memberIds($communityId)) !== []) {
            throw new HttpError(422, 'Add people to the community first.');
        }
    }

    public function attach(int $conversationId, int $communityId, bool $broadcast): void
    {
        $this->communities->attach($conversationId, $communityId, $broadcast);
    }

    /** @return list<int> */
    public function adminIds(int $communityId): array
    {
        return $this->communities->adminIds($communityId);
    }

    /** @param list<string> $allowed */
    private function requireRole(int $userId, int $communityId, array $allowed): string
    {
        $role = $this->communities->find($communityId) === null ? null : $this->communities->roleOf($communityId, $userId);
        if ($role === null) {
            throw new HttpError(404, 'Community not found.');
        }
        if (!in_array($role, $allowed, true)) {
            throw new HttpError(403, 'Only the community\'s ' . ($allowed === ['owner'] ? 'owner' : 'owner and admins') . ' can do that.');
        }

        return $role;
    }

    /** @param list<int> $conversationIds conversations whose members should reload too */
    private function publish(int $communityId, array $conversationIds = []): void
    {
        $members = $this->communities->memberIds($communityId);
        $this->events->publish($members, 'community.updated', ['community_id' => $communityId]);
        foreach ($conversationIds as $cid) {
            $this->events->publish($this->conversations->memberIds($cid), 'conversation.updated', ['conversation_id' => $cid]);
        }
    }

    /** @return array<string, mixed> */
    private function present(int $communityId): array
    {
        $community = $this->communities->find($communityId);
        if ($community === null) {
            throw new HttpError(404, 'Community not found.');
        }

        return [
            'id' => $community['id'],
            'title' => $community['title'],
            'created_by' => $community['created_by'],
            'members' => $this->communities->members($communityId),
            'conversation_ids' => $this->communities->conversationIds($communityId),
        ];
    }
}
