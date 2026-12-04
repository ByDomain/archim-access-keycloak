<?php

declare(strict_types=1);

namespace ArchIM\AccessKeycloak;

use ArchIM\Access\PublishedLanguage\AccountId;
use ArchIM\Access\PublishedLanguage\Issuer;
use ArchIM\Access\PublishedLanguage\Subject;
use ArchIM\Testing\Token\TestIssuer;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWKSet;
use Jose\Component\Signature\Algorithm\RS256;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Clock\ClockInterface;

/**
 * The test issuer of `archim/testing` signs tokens a module accepts as a provider's: verified against the key set it
 * publishes, with the claims a module validates, and the issuer and subject an account is identified by. Its tokens
 * stand for a Keycloak's in the apps' scenarios (`KeycloakDirectoryIntegrationTest` checks Keycloak's).
 */
final class TestIssuerTest extends TestCase
{
    private const string NOW = '2026-12-04T10:00:00+00:00';

    #[Test]
    public function a_token_is_signed_with_the_published_key_and_carries_the_standard_claims(): void
    {
        $issuer = new TestIssuer(self::clock());

        $token = $issuer->accessToken('anna', 'archim-party');

        self::assertTrue(self::verified($token, $issuer->keySet()));
        $now = new \DateTimeImmutable(self::NOW)->getTimestamp();
        $claims = self::claims($token);
        self::assertSame(
            ['iss' => TestIssuer::DEFAULT_ISSUER, 'sub' => 'anna', 'aud' => 'archim-party', 'iat' => $now, 'nbf' => $now, 'exp' => $now + 300, 'typ' => 'Bearer'],
            array_diff_key($claims, ['jti' => true]),
        );
        self::assertMatchesRegularExpression('/^[0-9a-f]{32}$/D', $claims['jti']);
        self::assertNotSame($claims['jti'], self::claims($issuer->accessToken('anna', 'archim-party'))['jti'], 'every token has its own id');
        self::assertSame(['alg' => 'RS256', 'typ' => 'JWT', 'kid' => TestIssuer::KEY_ID], self::header($token));
    }

    #[Test]
    public function the_key_set_holds_only_the_public_key(): void
    {
        $keys = new TestIssuer(self::clock())->keySet()['keys'];

        self::assertCount(1, $keys);
        self::assertSame(['RSA', 'RS256', 'sig', TestIssuer::KEY_ID], [$keys[0]['kty'], $keys[0]['alg'], $keys[0]['use'], $keys[0]['kid']]);
        self::assertArrayNotHasKey('d', $keys[0], 'no private exponent');
        self::assertArrayNotHasKey('p', $keys[0]);
    }

    #[Test]
    public function every_issuer_of_a_run_signs_with_one_key(): void
    {
        self::assertEquals(new TestIssuer(self::clock())->keySet(), new TestIssuer(self::clock(), 'https://other.archim.test')->keySet());
    }

    #[Test]
    public function a_token_names_its_issuer_and_takes_more_audiences_claims_and_its_lifetime(): void
    {
        $issuer = new TestIssuer(self::clock(), 'https://id.example.com/realms/archim');

        $claims = self::claims($issuer->accessToken('client-erp', ['archim-party', 'archim-product'], ['azp' => 'erp', 'typ' => 'at+jwt'], -60));

        self::assertSame('https://id.example.com/realms/archim', $claims['iss']);
        self::assertSame(['archim-party', 'archim-product'], $claims['aud']);
        self::assertSame('erp', $claims['azp']);
        self::assertSame('at+jwt', $claims['typ'], 'a claim given replaces the standard one');
        self::assertSame(new \DateTimeImmutable(self::NOW)->getTimestamp() - 60, $claims['exp'], 'an expired token');
    }

    #[Test]
    public function a_forged_token_fails_the_published_key(): void
    {
        $issuer = new TestIssuer(self::clock());

        $forged = $issuer->forgedAccessToken('anna', 'archim-party');

        self::assertFalse(self::verified($forged, $issuer->keySet()));
        self::assertSame(['alg' => 'RS256', 'typ' => 'JWT', 'kid' => TestIssuer::KEY_ID], self::header($forged), 'under the key id of the issuer');
        self::assertSame('anna', self::claims($forged)['sub']);
    }

    #[Test]
    public function a_token_carries_the_issuer_and_subject_an_account_is_identified_by(): void
    {
        $issuer = new TestIssuer(self::clock(), 'https://id.example.com/realms/archim');

        $claims = self::claims($issuer->accessToken('38fc5703-cf77-49ee-ab7a-d0424013f2c5', 'archim-party'));

        self::assertEquals(
            AccountId::of(Issuer::of('https://id.example.com/realms/archim'), Subject::of('38fc5703-cf77-49ee-ab7a-d0424013f2c5')),
            AccountId::of(Issuer::of($claims['iss']), Subject::of($claims['sub'])),
        );
    }

    /** @param array{keys: list<array<string, mixed>>} $keySet */
    private static function verified(string $token, array $keySet): bool
    {
        return new JWSVerifier(new AlgorithmManager([new RS256()]))
            ->verifyWithKeySet(new CompactSerializer()->unserialize($token), JWKSet::createFromKeyData($keySet), 0);
    }

    /** @return array<string, mixed> */
    private static function claims(string $token): array
    {
        return json_decode(new CompactSerializer()->unserialize($token)->getPayload() ?? '', true, flags: \JSON_THROW_ON_ERROR);
    }

    /** @return array<string, mixed> */
    private static function header(string $token): array
    {
        return new CompactSerializer()->unserialize($token)->getSignature(0)->getProtectedHeader();
    }

    private static function clock(): ClockInterface
    {
        return new class (new \DateTimeImmutable(self::NOW)) implements ClockInterface {
            public function __construct(private readonly \DateTimeImmutable $now) {}

            public function now(): \DateTimeImmutable
            {
                return $this->now;
            }
        };
    }
}
