<?php

declare(strict_types=1);

namespace Deost\Ams\Mls;

use Deost\Ams\Http\HttpError;
use Deost\Ams\Transparency\TransparencyLog;

/**
 * The home-server end of the privacy relay.
 *
 * A browser that does not want this server to see where its sealed-sender posts come
 * from seals the whole request to this gate's X25519 key and hands the blob to a relay
 * run by someone else. The relay forwards the blob here and returns whatever comes
 * back; it cannot read the request, and this server only ever sees the relay's address.
 * The reply is sealed to a fresh key the browser put inside the request, so the relay
 * does not learn whether the post was accepted either. Sealed boxes both ways: the
 * shape of Oblivious HTTP (RFC 9458) on libsodium primitives.
 *
 * The gate's public key is signed with the transparency log key so a browser can check
 * it against the log key its audit pinned, and nobody in front of the server can swap
 * in a key of their own.
 */
final class RelayGate
{
    public const KEY_CONTEXT = 'ams:relay-key:v1:';
    public const MAX_SEALED_BYTES = 1_048_576;

    private readonly string $publicKey;
    private readonly string $secretKey;

    /** @param list<string> $relays origins of relays the operator suggests to browsers */
    public function __construct(string $seed, private readonly TransparencyLog $log, private readonly array $relays = [])
    {
        $pair = sodium_crypto_box_seed_keypair($seed);
        $this->publicKey = sodium_crypto_box_publickey($pair);
        $this->secretKey = sodium_crypto_box_secretkey($pair);
    }

    /** @return array{public_key: string, signature: string, log_public_key: string, relays: list<string>} */
    public function describe(): array
    {
        return [
            'public_key' => base64_encode($this->publicKey),
            'signature' => base64_encode($this->log->sign(self::KEY_CONTEXT . $this->publicKey)),
            'log_public_key' => base64_encode($this->log->publicKey()),
            'relays' => $this->relays,
        ];
    }

    /**
     * Open one relayed request, run it, and seal the answer for the browser.
     *
     * @param callable(string $path, array<string, mixed> $body): array{status: int, body: mixed} $dispatch
     * @return string base64 sealed box over JSON {status, body}
     */
    public function handle(string $sealed, callable $dispatch): string
    {
        if (strlen($sealed) > self::MAX_SEALED_BYTES * 4 / 3 + 4) {
            throw new HttpError(413, 'Relayed request too large.');
        }
        $raw = base64_decode($sealed, true);
        $plain = $raw === false ? false : sodium_crypto_box_seal_open($raw, sodium_crypto_box_keypair_from_secretkey_and_publickey($this->secretKey, $this->publicKey));
        if ($plain === false) {
            throw new HttpError(400, 'The relayed request is not sealed to this server.');
        }
        $request = json_decode($plain, true);
        $replyKey = is_array($request) && is_string($request['reply_key'] ?? null) ? base64_decode($request['reply_key'], true) : false;
        if (!is_array($request) || !is_string($request['path'] ?? null) || !is_array($request['body'] ?? null)
            || $replyKey === false || strlen($replyKey) !== SODIUM_CRYPTO_BOX_PUBLICKEYBYTES) {
            throw new HttpError(422, 'A relayed request carries path, body and reply_key.');
        }

        try {
            $result = $dispatch($request['path'], $request['body']);
        } catch (HttpError $e) {
            $result = ['status' => $e->status, 'body' => ['error' => $e->getMessage()]];
        }

        return base64_encode(sodium_crypto_box_seal(json_encode($result, JSON_THROW_ON_ERROR), $replyKey));
    }

    /** Which direct endpoint a relayed path stands for. Only sealed-sender posts may travel this way. */
    public static function conversationFor(string $path): int
    {
        if (preg_match('#^/api/mls/conversations/(\d+)/sealed$#', $path, $m) !== 1) {
            throw new HttpError(404, 'Only sealed-sender posts can be relayed.');
        }

        return (int) $m[1];
    }
}
