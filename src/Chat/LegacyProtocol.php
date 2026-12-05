<?php

declare(strict_types=1);

namespace Deost\Ams\Chat;

/**
 * What this server still accepts of the legacy v3 protocol (X25519 sealed epoch keys,
 * no post-quantum key establishment). Set with V3_CONVERSATIONS.
 *
 *  - allow:     v3 conversations can be created when someone involved has no MLS
 *               device, and existing ones keep working. The default, as before.
 *  - no-new:    no new v3 conversation is created; existing ones keep working and can
 *               be upgraded to MLS from the key panel.
 *  - read-only: as no-new, and existing v3 conversations take no new messages or key
 *               rotations. Their history stays readable, and they can still be
 *               upgraded to MLS once every member has a device.
 *
 * Every step only refuses more; none of them changes how anything is encrypted.
 */
enum LegacyProtocol: string
{
    case Allow = 'allow';
    case NoNew = 'no-new';
    case ReadOnly = 'read-only';

    public static function fromEnv(?string $value): self
    {
        $value = strtolower(trim((string) $value));
        if ($value === '') {
            return self::Allow;
        }

        return self::tryFrom($value)
            ?? throw new \InvalidArgumentException("V3_CONVERSATIONS must be allow, no-new or read-only, not \"$value\".");
    }

    public function allowsCreate(): bool
    {
        return $this === self::Allow;
    }

    public function allowsWrite(): bool
    {
        return $this !== self::ReadOnly;
    }
}
