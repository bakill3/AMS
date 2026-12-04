<?php

declare(strict_types=1);

namespace Deost\Ams\Repository;

use PDO;

final class CommunityRepository
{
    public function __construct(private readonly PDO $pdo)
    {
    }

    public function create(string $title, int $ownerId): int
    {
        $this->pdo->beginTransaction();
        try {
            $this->pdo->prepare('INSERT INTO communities (title, created_by) VALUES (?, ?)')->execute([$title, $ownerId]);
            $id = (int) $this->pdo->lastInsertId();
            $this->pdo->prepare("INSERT INTO community_members (community_id, user_id, role) VALUES (?, ?, 'owner')")->execute([$id, $ownerId]);
            $this->pdo->commit();
        } catch (\Throwable $e) {
            $this->pdo->rollBack();
            throw $e;
        }

        return $id;
    }

    /** @return array{id: int, title: string, created_by: int}|null */
    public function find(int $id): ?array
    {
        $stmt = $this->pdo->prepare('SELECT id, title, created_by FROM communities WHERE id = ?');
        $stmt->execute([$id]);
        $row = $stmt->fetch();

        return $row === false ? null : ['id' => (int) $row['id'], 'title' => (string) $row['title'], 'created_by' => (int) $row['created_by']];
    }

    public function roleOf(int $communityId, int $userId): ?string
    {
        $stmt = $this->pdo->prepare('SELECT role FROM community_members WHERE community_id = ? AND user_id = ?');
        $stmt->execute([$communityId, $userId]);
        $role = $stmt->fetchColumn();

        return $role === false ? null : (string) $role;
    }

    /** @return list<int> */
    public function idsFor(int $userId): array
    {
        $stmt = $this->pdo->prepare('SELECT community_id FROM community_members WHERE user_id = ? ORDER BY community_id');
        $stmt->execute([$userId]);

        return array_values(array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN)));
    }

    /** @return list<array{id: int, username: string, display_name: string, box_public: string, sign_public: string, role: string}> */
    public function members(int $communityId): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT u.id, u.username, u.display_name, u.box_public, u.sign_public, cm.role FROM community_members cm JOIN users u ON u.id = cm.user_id
             WHERE cm.community_id = ? ORDER BY cm.joined_at, u.id'
        );
        $stmt->execute([$communityId]);

        return array_values(array_map(static fn (array $r): array => ['id' => (int) $r['id'], 'username' => (string) $r['username'], 'display_name' => (string) $r['display_name'],
            'box_public' => base64_encode((string) $r['box_public']), 'sign_public' => base64_encode((string) $r['sign_public']), 'role' => (string) $r['role']], $stmt->fetchAll()));
    }

    /** @return list<int> */
    public function memberIds(int $communityId): array
    {
        return array_column($this->members($communityId), 'id');
    }

    /** @return list<int> user ids allowed to post in the community's channels */
    public function adminIds(int $communityId): array
    {
        $stmt = $this->pdo->prepare("SELECT user_id FROM community_members WHERE community_id = ? AND role IN ('owner', 'admin') ORDER BY user_id");
        $stmt->execute([$communityId]);

        return array_values(array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN)));
    }

    /** @param list<int> $userIds */
    public function addMembers(int $communityId, array $userIds): void
    {
        $stmt = $this->pdo->prepare("INSERT IGNORE INTO community_members (community_id, user_id, role) VALUES (?, ?, 'member')");
        foreach ($userIds as $userId) {
            $stmt->execute([$communityId, $userId]);
        }
    }

    public function removeMember(int $communityId, int $userId): void
    {
        $this->pdo->prepare('DELETE FROM community_members WHERE community_id = ? AND user_id = ?')->execute([$communityId, $userId]);
    }

    public function setRole(int $communityId, int $userId, string $role): void
    {
        $this->pdo->prepare('UPDATE community_members SET role = ? WHERE community_id = ? AND user_id = ?')->execute([$role, $communityId, $userId]);
    }

    /** @return list<int> conversations that belong to the community */
    public function conversationIds(int $communityId): array
    {
        $stmt = $this->pdo->prepare('SELECT id FROM conversations WHERE community_id = ? ORDER BY id');
        $stmt->execute([$communityId]);

        return array_values(array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN)));
    }

    public function attach(int $conversationId, int $communityId, bool $broadcast): void
    {
        $this->pdo->prepare('UPDATE conversations SET community_id = ?, broadcast = ? WHERE id = ?')->execute([$communityId, $broadcast ? 1 : 0, $conversationId]);
    }
}
