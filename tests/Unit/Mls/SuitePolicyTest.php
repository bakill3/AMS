<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Unit\Mls;

use Deost\Ams\Mls\SuitePolicy;
use Deost\Ams\Tests\Integration\IntegrationTestCase;
use Deost\Ams\Transparency\TransparencyLog;

final class SuitePolicyTest extends IntegrationTestCase
{
    private function log(): TransparencyLog
    {
        $app = $this->appWithDatabase();

        return new TransparencyLog($app->pdo(), $app->vault()->derive('transparency-log-signing-key'));
    }

    public function testPolicyIsSignedByTheLogKeyAndNamesAPreferredSuite(): void
    {
        $log = $this->log();
        $policy = SuitePolicy::fromEnv($log, ' MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519, MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519 ', 'MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519', 7);
        $out = $policy->toArray();

        self::assertSame('MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519', $out['preferred']);
        self::assertCount(2, $out['allowed']);
        self::assertSame(['MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519'], $out['deprecated']);
        self::assertSame(7, $out['version']);
        self::assertSame(base64_encode($log->publicKey()), $out['log_public_key']);
        self::assertTrue(sodium_crypto_sign_verify_detached(base64_decode($out['signature']), SuitePolicy::message($out), $log->publicKey()));

        // Any change to the signed fields breaks the signature.
        $forged = ['version' => 6] + $out;
        self::assertFalse(sodium_crypto_sign_verify_detached(base64_decode($out['signature']), SuitePolicy::message($forged), $log->publicKey()));
    }

    public function testDefaultsAndInvalidConfiguration(): void
    {
        $log = $this->log();
        self::assertSame([SuitePolicy::DEFAULT_SUITE], SuitePolicy::fromEnv($log, '', '', 1)->allowed);

        $hybrid = SuitePolicy::HYBRID_SUITES;
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('cannot be both allowed and deprecated');
        SuitePolicy::fromEnv($log, "{$hybrid[0]},{$hybrid[1]}", $hybrid[1], 1);
    }

    public function testAClassicalSuiteCannotBeAllowed(): void
    {
        $log = $this->log();
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('remove MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519');
        SuitePolicy::fromEnv($log, SuitePolicy::DEFAULT_SUITE . ',MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519', '', 2);
    }
}
