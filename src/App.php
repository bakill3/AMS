<?php

declare(strict_types=1);

namespace Deost\Ams;

use Deost\Ams\Account\SealedBlobs;
use Deost\Ams\Auth\AccountService;
use Deost\Ams\Calls\IceServers;
use Deost\Ams\Community\CommunityService;
use Deost\Ams\Repository\CommunityRepository;
use Deost\Ams\Auth\LoginThrottle;
use Deost\Ams\Auth\PasskeyService;
use Deost\Ams\Auth\SessionRegistry;
use Deost\Ams\Chat\ChatService;
use Deost\Ams\Chat\LegacyProtocol;
use Deost\Ams\Crypto\Vault;
use Deost\Ams\Entropy\AnuQrngSource;
use Deost\Ams\Entropy\CurlTransport;
use Deost\Ams\Entropy\EntropyLedger;
use Deost\Ams\Entropy\EntropyPool;
use Deost\Ams\Entropy\FailoverSource;
use Deost\Ams\Entropy\RandomOrgSource;
use Deost\Ams\Federation\CurlTransport as FederationTransport;
use Deost\Ams\Federation\FederatedConversations;
use Deost\Ams\Federation\Outbox;
use Deost\Ams\Federation\OutboxDelivery;
use Deost\Ams\Federation\Federation;
use Deost\Ams\Federation\PeerAddress;
use Deost\Ams\Federation\Peers;
use Deost\Ams\Http\Kernel;
use Deost\Ams\Mls\DeliveryService;
use Deost\Ams\Mls\KeyPackageThrottle;
use Deost\Ams\Mls\RelayGate;
use Deost\Ams\Mls\SealPolicy;
use Deost\Ams\Mls\SuitePolicy;
use Deost\Ams\Realtime\EventBus;
use Deost\Ams\Realtime\Presence;
use Deost\Ams\Repository\AttachmentRepository;
use Deost\Ams\Repository\ConversationRepository;
use Deost\Ams\Repository\DeviceRepository;
use Deost\Ams\Repository\MessageRepository;
use Deost\Ams\Repository\PasskeyRepository;
use Deost\Ams\Repository\UserRepository;
use Deost\Ams\Support\Database;
use Deost\Ams\Support\Env;
use Deost\Ams\Support\RateLimiter;
use Deost\Ams\Support\RedisFactory;
use Deost\Ams\Transparency\TransparencyLog;
use Dotenv\Dotenv;
use PDO;

/**
 * Service container. Each service is built the first time it is asked for.
 */
final class App
{
    /** @var array<string, object> */
    private array $services = [];

    private function __construct(public readonly string $root)
    {
    }

    public static function boot(string $root): self
    {
        if (is_file($root . '/.env')) {
            Dotenv::createImmutable($root)->safeLoad();
        }
        date_default_timezone_set('UTC');

        return new self($root);
    }

    /**
     * @template T of object
     * @param callable(): T $factory
     * @return T
     */
    private function once(string $id, callable $factory): object
    {
        /** @var T */
        return $this->services[$id] ??= $factory();
    }

    public function pdo(): PDO
    {
        return $this->once(PDO::class, static fn () => Database::connect());
    }

    public function redis(): \Redis
    {
        return $this->once(\Redis::class, static fn () => RedisFactory::connect());
    }

    public function storagePath(): string
    {
        return Env::get('AMS_STORAGE', $this->root . '/storage') ?? $this->root . '/storage';
    }

    public function vault(): Vault
    {
        return $this->once(Vault::class, fn () => Vault::load(Env::get('APP_KEY'), $this->storagePath()));
    }

    public function ledger(): EntropyLedger
    {
        return $this->once(EntropyLedger::class, fn () => new EntropyLedger($this->pdo()));
    }

    public function entropy(): EntropyPool
    {
        return $this->once(EntropyPool::class, function () {
            // Signed first: a random.org batch can be audited, an ANU batch cannot.
            $sources = [];
            $http = new CurlTransport();
            $randomOrg = Env::get('RANDOMORG_API_KEY', Env::get('RANDOMORG_API'));
            if ($randomOrg !== null && trim($randomOrg, "'\" ") !== '') {
                $sources[] = new RandomOrgSource(trim($randomOrg, "'\" "), $http);
            }
            $anu = Env::get('ANU_QRNG_API_KEY');
            if ($anu !== null && trim($anu, "'\" ") !== '') {
                $sources[] = new AnuQrngSource(trim($anu, "'\" "), $http);
            }
            $remote = $sources === [] ? null : new FailoverSource($this->redis(), $sources);

            return new EntropyPool($this->redis(), $remote, $this->ledger(), Env::int('ENTROPY_REFILL_BYTES', 1024));
        });
    }

    public function transparency(): TransparencyLog
    {
        return $this->once(TransparencyLog::class, function () {
            // TRANSPARENCY_WITNESSES: comma-separated base64 Ed25519 keys printed by `bin/ams transparency:witness`.
            $witnesses = [];
            foreach (explode(',', (string) Env::get('TRANSPARENCY_WITNESSES', '')) as $key) {
                $raw = base64_decode(trim($key), true);
                if ($raw !== false && strlen($raw) === SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
                    $witnesses[] = $raw;
                }
            }

            return new TransparencyLog($this->pdo(), $this->vault()->derive('transparency-log-signing-key'), $witnesses);
        });
    }

    public function users(): UserRepository
    {
        return $this->once(UserRepository::class, fn () => new UserRepository($this->pdo()));
    }

    public function conversations(): ConversationRepository
    {
        return $this->once(ConversationRepository::class, fn () => new ConversationRepository($this->pdo()));
    }

    public function messages(): MessageRepository
    {
        return $this->once(MessageRepository::class, fn () => new MessageRepository($this->pdo()));
    }

    public function attachments(): AttachmentRepository
    {
        return $this->once(AttachmentRepository::class, fn () => new AttachmentRepository($this->pdo(), $this->storagePath() . DIRECTORY_SEPARATOR . 'attachments'));
    }

    public function accounts(): AccountService
    {
        return $this->once(AccountService::class, fn () => new AccountService($this->users(), $this->transparency(), $this->vault()));
    }

    public function sessions(): SessionRegistry
    {
        return $this->once(SessionRegistry::class, fn () => new SessionRegistry($this->redis()));
    }

    public function passkeys(string $rpId): PasskeyService
    {
        return new PasskeyService(new PasskeyRepository($this->pdo()), $this->users(), Env::get('WEBAUTHN_RP_ID', $rpId) ?? $rpId);
    }

    public function devices(): DeviceRepository
    {
        return $this->once(DeviceRepository::class, fn () => new DeviceRepository($this->pdo(), Env::int('KEY_PACKAGE_TTL_DAYS', 30)));
    }

    public function suitePolicy(): SuitePolicy
    {
        return $this->once(SuitePolicy::class, fn () => SuitePolicy::fromEnv(
            $this->transparency(),
            (string) Env::get('MLS_CIPHERSUITES', SuitePolicy::DEFAULT_SUITE),
            (string) Env::get('MLS_CIPHERSUITES_DEPRECATED', ''),
            Env::int('MLS_POLICY_VERSION', 1),
        ));
    }

    /**
     * AMS_HOST is this server's public host name (with port if not the default). Unset,
     * the server neither serves nor makes federation requests.
     *
     * Peers on loopback, private and unique-local addresses are refused unless
     * FEDERATION_ALLOW_PRIVATE is set; it defaults to FEDERATION_ALLOW_HTTP, the
     * development switch the local two-server setups already use.
     */
    public function federation(): Federation
    {
        return $this->once(Federation::class, fn () => new Federation(
            Env::get('AMS_HOST'),
            $this->transparency(),
            $this->suitePolicy(),
            $this->users(),
            $this->devices(),
            new Peers($this->pdo()),
            new FederationTransport(8.0, new PeerAddress(Env::bool('FEDERATION_ALLOW_PRIVATE', Env::bool('FEDERATION_ALLOW_HTTP')))),
            $this->redis(),
            Env::bool('FEDERATION_ALLOW_HTTP'),
            trustedWitnesses: Federation::parseTrustedWitnesses((string) Env::get('FEDERATION_PEER_WITNESSES', '')),
        ));
    }

    public function relayGate(): RelayGate
    {
        return $this->once(RelayGate::class, fn () => new RelayGate(
            $this->vault()->derive('relay-gate-box-key'),
            $this->transparency(),
            self::relayUrls(),
        ));
    }

    /**
     * RELAY_URLS: comma-separated origins of privacy relays this deployment suggests.
     *
     * @return list<string>
     */
    public static function relayUrls(): array
    {
        $urls = [];
        foreach (explode(',', (string) Env::get('RELAY_URLS', '')) as $url) {
            $url = rtrim(trim($url), '/');
            if (preg_match('#^https?://[^/\s]+$#', $url) === 1) {
                $urls[] = $url;
            }
        }

        return $urls;
    }

    public function mls(): DeliveryService
    {
        return $this->once(DeliveryService::class, fn () => new DeliveryService(
            $this->devices(),
            $this->users(),
            $this->conversations(),
            $this->messages(),
            $this->transparency(),
            $this->events(),
            $this->chat(),
            Env::get('AMS_HOST') !== null ? $this->federatedConversations() : null,
            $this->communities(),
            $this->keyPackageThrottle(),
            $this->rateLimiter(),
            SealPolicy::fromEnv(Env::get('CLASSICAL_SEALS')),
        ));
    }

    public function keyPackageThrottle(): KeyPackageThrottle
    {
        return $this->once(KeyPackageThrottle::class, fn () => new KeyPackageThrottle($this->rateLimiter()));
    }

    public function sealedBlobs(): SealedBlobs
    {
        return $this->once(SealedBlobs::class, fn () => new SealedBlobs($this->pdo(), $this->events()));
    }

    public function communityRepository(): CommunityRepository
    {
        return $this->once(CommunityRepository::class, fn () => new CommunityRepository($this->pdo()));
    }

    public function communities(): CommunityService
    {
        return $this->once(CommunityService::class, fn () => new CommunityService(
            $this->communityRepository(),
            $this->conversations(),
            $this->users(),
            $this->events(),
        ));
    }

    public function federatedConversations(): FederatedConversations
    {
        return $this->once(FederatedConversations::class, fn () => new FederatedConversations(
            $this->federation(),
            $this->conversations(),
            $this->messages(),
            $this->devices(),
            $this->users(),
            new Outbox($this->pdo()),
            $this->events(),
            $this->outboxDelivery(),
            $this->keyPackageThrottle(),
            $this->rateLimiter(),
        ));
    }

    public function outboxDelivery(): OutboxDelivery
    {
        return $this->once(OutboxDelivery::class, fn () => new OutboxDelivery($this->federation(), new Outbox($this->pdo())));
    }

    public function passkeyRepository(): PasskeyRepository
    {
        return $this->once(PasskeyRepository::class, fn () => new PasskeyRepository($this->pdo()));
    }

    public function events(): EventBus
    {
        return $this->once(EventBus::class, fn () => new EventBus($this->redis()));
    }

    public function presence(): Presence
    {
        return $this->once(Presence::class, fn () => new Presence($this->redis()));
    }

    public function iceServers(): IceServers
    {
        return $this->once(IceServers::class, fn () => new IceServers(
            IceServers::fromList(Env::get('ICE_STUN_URLS')),
            IceServers::fromList(Env::get('ICE_TURN_URLS')),
            Env::get('ICE_TURN_SECRET'),
            Env::int('ICE_TURN_TTL', 3600),
        ));
    }

    public function loginThrottle(): LoginThrottle
    {
        return $this->once(LoginThrottle::class, fn () => new LoginThrottle($this->rateLimiter()));
    }

    public function rateLimiter(): RateLimiter
    {
        return $this->once(RateLimiter::class, fn () => new RateLimiter($this->redis()));
    }

    public function chat(): ChatService
    {
        return $this->once(ChatService::class, fn () => new ChatService(
            $this->users(),
            $this->conversations(),
            $this->messages(),
            $this->attachments(),
            $this->entropy(),
            $this->events(),
            $this->devices(),
            Env::int('ROTATE_EVERY_MESSAGES', 500),
            Env::int('ROTATE_EVERY_SECONDS', 7 * 86400),
            $this->communityRepository(),
            LegacyProtocol::fromEnv(Env::get('V3_CONVERSATIONS')),
        ));
    }

    public function kernel(): Kernel
    {
        return $this->once(Kernel::class, fn () => new Kernel($this, Kernel::routes()));
    }
}
