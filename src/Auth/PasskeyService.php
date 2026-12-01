<?php

declare(strict_types=1);

namespace Deost\Ams\Auth;

use Deost\Ams\Http\HttpError;
use Deost\Ams\Repository\PasskeyRepository;
use Deost\Ams\Repository\UserRepository;
use lbuchs\WebAuthn\WebAuthn;
use lbuchs\WebAuthn\WebAuthnException;

/**
 * Passkey (WebAuthn) sign-in.
 *
 * Signing in proves who you are - but with end-to-end encryption you also need your
 * private keys. Browsers that support the WebAuthn PRF extension derive a secret from
 * the passkey itself; the browser uses it to encrypt a copy of the private keys
 * ("wrapped identity"), so a passkey alone both signs you in and unlocks your keys.
 * Without PRF support, a passkey signs you in and the password unlocks the keys.
 */
final class PasskeyService
{
    private const SESSION_KEY = '_webauthn';

    public function __construct(
        private readonly PasskeyRepository $passkeys,
        private readonly UserRepository $users,
        private readonly string $rpId,
        private readonly string $rpName = 'AMS',
    ) {
    }

    /**
     * @param array<string, mixed> $user
     * @return object WebAuthn creation options (binary fields base64url-encoded)
     */
    public function registrationOptions(array $user): object
    {
        $webauthn = $this->webauthn();
        $args = $webauthn->getCreateArgs(
            pack('J', $user['id']),
            $user['username'],
            $user['display_name'],
            120,
            true,  // discoverable credential: sign in without typing a username
            true,  // require user verification (biometrics / PIN)
            null,
            $this->passkeys->credentialIds($user['id']),
        );
        $this->remember('register', $webauthn->getChallenge()->getBinaryString(), $user['id']);

        return $args;
    }

    /**
     * @param array<string, mixed> $input
     */
    public function register(int $userId, array $input): int
    {
        $challenge = $this->recall('register', $userId);
        $label = trim((string) ($input['label'] ?? 'Passkey')) ?: 'Passkey';
        $wrapped = isset($input['wrapped_identity']) && is_string($input['wrapped_identity'])
            ? base64_decode($input['wrapped_identity'], true)
            : null;
        if ($wrapped === false) {
            throw new HttpError(422, 'Invalid wrapped identity.');
        }

        try {
            $data = $this->webauthn()->processCreate(
                self::b64url((string) ($input['client_data_json'] ?? '')),
                self::b64url((string) ($input['attestation_object'] ?? '')),
                $challenge,
                true,
                true,
                false,
            );
        } catch (WebAuthnException $e) {
            throw new HttpError(422, 'Passkey registration failed: ' . $e->getMessage());
        }

        return $this->passkeys->create($userId, $data->credentialId, $data->credentialPublicKey, (int) $data->signatureCounter, mb_substr($label, 0, 64), $wrapped);
    }

    /** @return object WebAuthn request options for a discoverable-credential sign-in */
    public function loginOptions(): object
    {
        $webauthn = $this->webauthn();
        $args = $webauthn->getGetArgs([], 120, true, true, true, true, true, true);
        $this->remember('login', $webauthn->getChallenge()->getBinaryString(), null);

        return $args;
    }

    /**
     * @param array<string, mixed> $input
     * @return array{user: array<string, mixed>, wrapped_identity: string|null}
     */
    public function login(array $input): array
    {
        $challenge = $this->recall('login', null);
        $passkey = $this->passkeys->findByCredential(self::b64url((string) ($input['credential_id'] ?? '')));
        if ($passkey === null) {
            throw new HttpError(422, 'This passkey is not registered with AMS.');
        }

        $webauthn = $this->webauthn();
        try {
            $webauthn->processGet(
                self::b64url((string) ($input['client_data_json'] ?? '')),
                self::b64url((string) ($input['authenticator_data'] ?? '')),
                self::b64url((string) ($input['signature'] ?? '')),
                $passkey['public_key'],
                $challenge,
                (int) $passkey['sign_count'],
                true,
            );
        } catch (WebAuthnException $e) {
            throw new HttpError(422, 'Passkey sign-in failed: ' . $e->getMessage());
        }

        $this->passkeys->touch((int) $passkey['id'], (int) ($webauthn->getSignatureCounter() ?? $passkey['sign_count']));
        $user = $this->users->findById((int) $passkey['user_id']) ?? throw new HttpError(404, 'Account not found.');

        return [
            'user' => $user,
            'wrapped_identity' => $passkey['wrapped_identity'] === null ? null : base64_encode($passkey['wrapped_identity']),
        ];
    }

    private function webauthn(): WebAuthn
    {
        return new WebAuthn($this->rpName, $this->rpId, ['none', 'packed', 'apple', 'android-key', 'android-safetynet', 'fido-u2f', 'tpm'], true);
    }

    private function remember(string $purpose, string $challenge, ?int $userId): void
    {
        $_SESSION[self::SESSION_KEY] = ['purpose' => $purpose, 'challenge' => base64_encode($challenge), 'user' => $userId, 'at' => time()];
    }

    private function recall(string $purpose, ?int $userId): string
    {
        $state = $_SESSION[self::SESSION_KEY] ?? null;
        unset($_SESSION[self::SESSION_KEY]);

        if (!is_array($state) || $state['purpose'] !== $purpose || $state['user'] !== $userId || time() - (int) $state['at'] > 300) {
            throw new HttpError(422, 'The passkey challenge expired. Please try again.');
        }

        return (string) base64_decode((string) $state['challenge'], true);
    }

    private static function b64url(string $value): string
    {
        $decoded = base64_decode(strtr($value, '-_', '+/') . str_repeat('=', (4 - strlen($value) % 4) % 4), true);

        return $decoded === false ? '' : $decoded;
    }
}
