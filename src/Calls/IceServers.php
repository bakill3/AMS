<?php

declare(strict_types=1);

namespace Deost\Ams\Calls;

/**
 * STUN and TURN servers handed to the browser for calls.
 *
 * Media goes peer to peer over DTLS-SRTP, so a TURN server only ever relays ciphertext.
 * TURN credentials follow the TURN REST scheme that coturn implements with
 * `use-auth-secret`: the username is "expiry:user" and the password is
 * base64(HMAC-SHA1(secret, username)), so they expire without any shared state.
 */
final class IceServers
{
    /**
     * @param list<string> $stunUrls
     * @param list<string> $turnUrls
     */
    public function __construct(
        private readonly array $stunUrls,
        private readonly array $turnUrls,
        private readonly ?string $turnSecret,
        private readonly int $ttlSeconds = 3600,
    ) {
    }

    /** @return list<string> */
    public static function fromList(?string $urls): array
    {
        return array_values(array_filter(array_map('trim', explode(',', (string) $urls)), static fn (string $u): bool => preg_match('/^(stun|stuns|turn|turns):/', $u) === 1));
    }

    public function relayAvailable(): bool
    {
        return $this->turnUrls !== [] && $this->turnSecret !== null && $this->turnSecret !== '';
    }

    /** @return list<array{urls: list<string>, username?: string, credential?: string}> */
    public function forUser(int $userId, ?int $now = null): array
    {
        $servers = [];
        if ($this->stunUrls !== []) {
            $servers[] = ['urls' => $this->stunUrls];
        }
        if ($this->relayAvailable()) {
            $username = (($now ?? time()) + $this->ttlSeconds) . ':' . $userId;
            $servers[] = [
                'urls' => $this->turnUrls,
                'username' => $username,
                'credential' => base64_encode(hash_hmac('sha1', $username, (string) $this->turnSecret, true)),
            ];
        }

        return $servers;
    }
}
