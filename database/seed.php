<?php

declare(strict_types=1);

/**
 * Demo data: four people, two direct chats and a group, all end-to-end
 * encrypted with the same protocol the browser uses (src/Crypto/Protocol.php).
 *
 * Runs inside bin/ams with $app in scope. Safe to run repeatedly.
 *
 * A real client derives keys and encrypts in the browser. Only this demo
 * seeder does it server-side, because the demo users have no browser yet.
 *
 * @var Deost\Ams\App $app
 */

use Deost\Ams\Crypto\Protocol;
use Deost\Ams\Entropy\EntropyPool;

if ($app->users()->findByUsername('alice') !== null) {
    fwrite(STDOUT, 'Demo data already present.' . PHP_EOL);

    return;
}

$demoPassword = 'atmospheric';
$identities = [];

$createUser = static function (string $username, string $name) use ($app, &$identities, $demoPassword): int {
    $salt = random_bytes(Protocol::SALT_BYTES);
    $keys = Protocol::deriveKeys($demoPassword, $salt);
    $identity = Protocol::newIdentity();

    $user = $app->accounts()->register([
        'username' => $username,
        'display_name' => $name,
        'auth_key' => base64_encode($keys['auth']),
        'kdf_salt' => base64_encode($salt),
        'kdf_ops' => Protocol::KDF_OPS,
        'kdf_mem' => Protocol::KDF_MEM,
        'box_public' => base64_encode($identity['box_public']),
        'sign_public' => base64_encode($identity['sign_public']),
        'identity_ciphertext' => base64_encode(Protocol::sealIdentity($identity['box_secret'], $identity['sign_secret'], $keys['unlock'], Protocol::identityContext($username))),
    ]);
    $identities[$user['id']] = $identity;

    return $user['id'];
};

/** Draw signed noise exactly as a browser would, and mix it with local randomness. */
$newKey = static function (int $userId) use ($app): array {
    $draw = $app->entropy()->draw($userId);
    $noise = null;
    if ($draw['source'] === EntropyPool::SOURCE_NOISE) {
        $random = json_decode($draw['random'], true, 512, JSON_THROW_ON_ERROR);
        $noise = substr(base64_decode($random['data'][0]), $draw['index'] * EntropyPool::CHUNK_BYTES, EntropyPool::CHUNK_BYTES);
    }

    return [$draw['draw_id'], Protocol::mixKey($noise)];
};

$start = static function (int $creator, string $kind, array $usernames, ?string $title) use ($app, $newKey, &$identities): array {
    [$drawId, $key] = $newKey($creator);
    $members = [$creator, ...array_map(static fn ($u) => $app->users()->findByUsername($u)['id'], $usernames)];
    $sealed = [];
    foreach ($members as $id) {
        $sealed[(string) $id] = base64_encode(Protocol::sealKey($key, $identities[$id]['box_public']));
    }
    $conversation = $app->chat()->create($creator, $kind, $usernames, $title, $drawId, $sealed)['conversation'];

    return [$conversation['id'], $key];
};

$say = static function (int $conversationId, string $key, int $sender, string $text) use ($app, &$identities): void {
    $counter = $app->messages()->nextCounter($conversationId, 1, $sender);
    $sealed = Protocol::encryptMessage(
        ['v' => 2, 'id' => bin2hex(random_bytes(8)), 'ts' => (int) (microtime(true) * 1000), 'text' => $text],
        $key, $conversationId, 1, $sender, $counter, $identities[$sender]['sign_secret'],
    );
    $app->chat()->send($sender, $conversationId, 1, $counter, $sealed['nonce'], $sealed['ciphertext'], $sealed['signature']);
};

$alice = $createUser('alice', 'Alice Moreau');
$bob = $createUser('bob', 'Bob Tanaka');
$carol = $createUser('carol', 'Carol Okafor');
$createUser('dave', 'Dave Lindqvist');

[$aliceBob, $key] = $start($alice, 'direct', ['bob'], null);
foreach ([
    [$bob, 'Our key was seeded by real atmospheric noise ⛈️ and this time even the server cannot read it.'],
    [$alice, 'End-to-end: my browser mixed the noise with its own randomness and sealed the key to your public key.'],
    [$bob, 'And random.org signed the noise. Open the key panel - you can verify the receipt yourself.'],
    [$alice, 'Flip on Cipher view: that base64 is all the server ever stores.'],
] as [$sender, $text]) {
    $say($aliceBob, $key, $sender, $text);
}

[$aliceCarol, $key] = $start($carol, 'direct', ['alice'], null);
$say($aliceCarol, $key, $carol, 'Hey Alice! Welcome to AMS 👋 Every message here is encrypted and signed in the browser.');

[$group, $key] = $start($alice, 'group', ['bob', 'carol'], 'Storm Chasers ⛈️');
foreach ([
    [$alice, 'Welcome to the group! One key, sealed separately to each of us.'],
    [$carol, 'If someone leaves, the next message rotates to a fresh noise-seeded key they never had.'],
    [$bob, 'And every public key is in the transparency log, so the server cannot swap one in quietly.'],
] as [$sender, $text]) {
    $say($group, $key, $sender, $text);
}

fwrite(STDOUT, 'Seeded demo users alice, bob, carol and dave (password: ' . $demoPassword . ').' . PHP_EOL);
