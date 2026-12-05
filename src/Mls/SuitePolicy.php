<?php

declare(strict_types=1);

namespace Deost\Ams\Mls;

use Deost\Ams\Transparency\TransparencyLog;

/**
 * Which MLS ciphersuites this deployment allows, prefers and has deprecated. The
 * policy is signed with the transparency log key, which clients already pin, and
 * carries a version that clients require to only grow, so a server (or whoever sits
 * in front of it) cannot quietly hand out an older, weaker policy.
 */
final class SuitePolicy
{
    public const DOMAIN = 'ams:mls-policy:v1:';
    public const DEFAULT_SUITE = 'MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519';

    /**
     * The suites a policy may allow: hybrid ML-KEM-768 + X25519 key establishment only.
     * Browsers refuse any policy that allows something else (MINIMUM_SUITES in
     * public/assets/mls.js), so the server refuses to start with one instead of
     * publishing a policy every client would ignore. Classical suites may still be
     * listed as deprecated, which tells clients to re-key groups found on them.
     */
    public const HYBRID_SUITES = [
        'MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519',
        'MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519',
    ];

    /**
     * @param list<string> $allowed first entry is the preferred suite
     * @param list<string> $deprecated groups on these suites should be re-keyed
     */
    public function __construct(
        private readonly TransparencyLog $log,
        public readonly array $allowed,
        public readonly array $deprecated,
        public readonly int $version,
    ) {
        if ($this->allowed === []) {
            throw new \InvalidArgumentException('MLS_CIPHERSUITES must allow at least one suite.');
        }
        if (($weak = self::belowFloor($this->allowed)) !== []) {
            throw new \InvalidArgumentException('MLS_CIPHERSUITES may only allow hybrid post-quantum suites (' . implode(', ', self::HYBRID_SUITES) . '); remove ' . implode(', ', $weak) . '.');
        }
        foreach ($this->deprecated as $suite) {
            if (in_array($suite, $this->allowed, true)) {
                throw new \InvalidArgumentException("Ciphersuite $suite cannot be both allowed and deprecated.");
            }
        }
    }

    public static function fromEnv(TransparencyLog $log, string $allowed, string $deprecated, int $version): self
    {
        $split = static fn (string $s): array => array_values(array_filter(array_map('trim', explode(',', $s)), static fn (string $x) => $x !== ''));

        return new self($log, $split($allowed) ?: [self::DEFAULT_SUITE], $split($deprecated), $version);
    }

    /**
     * @param list<string> $allowed
     * @return list<string> the entries that are not hybrid post-quantum suites
     */
    public static function belowFloor(array $allowed): array
    {
        return array_values(array_diff($allowed, self::HYBRID_SUITES));
    }

    public function preferred(): string
    {
        return $this->allowed[0];
    }

    /** @return array<string, mixed> the policy as published, signature included */
    public function toArray(): array
    {
        $body = ['allowed' => $this->allowed, 'preferred' => $this->preferred(), 'deprecated' => $this->deprecated, 'version' => $this->version];

        return $body + [
            'signature' => base64_encode($this->log->sign(self::message($body))),
            'log_public_key' => base64_encode($this->log->publicKey()),
        ];
    }

    /** @param array<string, mixed> $body */
    public static function message(array $body): string
    {
        return self::DOMAIN . json_encode(
            ['allowed' => $body['allowed'], 'preferred' => $body['preferred'], 'deprecated' => $body['deprecated'], 'version' => $body['version']],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES,
        );
    }
}
