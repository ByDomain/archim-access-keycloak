<?php

declare(strict_types=1);

namespace ArchIM\AccessKeycloak\Integration;

use ArchIM\Access\PublishedLanguage\AccountId;
use ArchIM\Access\PublishedLanguage\Issuer;
use ArchIM\Access\PublishedLanguage\Subject;
use ArchIM\AccessKeycloak\KeycloakDirectory;
use ArchIM\AccessKeycloak\KeycloakRequestFailed;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\HttpClient;

/**
 * The adapter against Keycloak itself (`compose.yaml`): what it asks is done in the realm, and the mail Keycloak sends
 * arrives in Mailpit.
 */
#[Group('integration')]
final class KeycloakDirectoryIntegrationTest extends TestCase
{
    protected function setUp(): void
    {
        KeycloakEnvironment::require($this);
    }

    #[Test]
    public function a_new_person_is_created_with_the_actions_of_an_invitation_and_mailed_them(): void
    {
        $address = KeycloakEnvironment::newAddress('invited');

        $subject = KeycloakEnvironment::directory()->invite($address);

        $user = KeycloakEnvironment::user($subject->value);
        self::assertSame($address, $user['email']);
        self::assertTrue($user['enabled']);
        self::assertEqualsCanonicalizing(KeycloakDirectory::INVITATION_ACTIONS, $user['requiredActions']);
        self::assertSame(['Update Your Account'], KeycloakEnvironment::mailsTo($address));
    }

    #[Test]
    public function inviting_a_person_again_finds_them_and_mails_the_invitation_again(): void
    {
        $address = KeycloakEnvironment::newAddress('invited-twice');
        $first = KeycloakEnvironment::directory()->invite($address);

        $again = KeycloakEnvironment::directory()->invite(strtoupper($address));

        self::assertEquals($first, $again, 'the same user, whatever the case of the address');
        self::assertCount(2, KeycloakEnvironment::mailsTo($address));
    }

    #[Test]
    public function a_person_who_can_already_sign_in_is_found_and_not_mailed(): void
    {
        $before = \count(KeycloakEnvironment::mailsTo(KeycloakEnvironment::ANNA));

        $subject = KeycloakEnvironment::directory()->invite(KeycloakEnvironment::ANNA);

        self::assertSame(KeycloakEnvironment::passwordToken(KeycloakEnvironment::ANNA, KeycloakEnvironment::ANNA_PASSWORD)['sub'], $subject->value);
        self::assertCount($before, KeycloakEnvironment::mailsTo(KeycloakEnvironment::ANNA));
    }

    #[Test]
    public function a_user_is_disabled_and_enabled_any_number_of_times(): void
    {
        $directory = KeycloakEnvironment::directory();
        $subject = $directory->invite(KeycloakEnvironment::newAddress('suspended'));

        $directory->disable($subject);
        $directory->disable($subject);
        self::assertFalse(KeycloakEnvironment::user($subject->value)['enabled']);

        $directory->enable($subject);
        $directory->enable($subject);
        self::assertTrue(KeycloakEnvironment::user($subject->value)['enabled']);
    }

    #[Test]
    public function a_credentials_reset_is_mailed(): void
    {
        $address = KeycloakEnvironment::newAddress('reset');
        $directory = KeycloakEnvironment::directory();
        $subject = $directory->invite($address);

        $directory->sendCredentialsReset($subject);

        self::assertSame(['Update Your Account', 'Update Your Account'], KeycloakEnvironment::mailsTo($address));
    }

    #[Test]
    public function a_user_keycloak_does_not_have_is_disabled_already_and_cannot_be_enabled(): void
    {
        $directory = KeycloakEnvironment::directory();
        $nobody = Subject::of('00000000-0000-0000-0000-000000000000');

        $directory->disable($nobody);

        $this->expectExceptionObject(KeycloakRequestFailed::notFound('enable', $nobody->value));
        $directory->enable($nobody);
    }

    #[Test]
    public function a_client_keycloak_does_not_accept_cannot_sign_in(): void
    {
        $directory = new KeycloakDirectory(HttpClient::create(), KeycloakEnvironment::realm('not-the-secret'));

        $this->expectExceptionObject(KeycloakRequestFailed::answered('sign in', 401));
        $directory->disable(Subject::of('00000000-0000-0000-0000-000000000000'));
    }

    #[Test]
    public function keycloak_tokens_carry_the_issuer_and_subject_an_account_is_identified_by(): void
    {
        $realm = KeycloakEnvironment::realm();
        $person = KeycloakEnvironment::passwordToken(KeycloakEnvironment::ANNA, KeycloakEnvironment::ANNA_PASSWORD);
        $client = KeycloakEnvironment::clientToken('archim-erp-example', 'archim-erp-example-secret');

        self::assertSame((string) $realm->issuer(), $person['iss']);
        self::assertEquals(
            AccountId::of(Issuer::of($person['iss']), KeycloakEnvironment::directory()->invite(KeycloakEnvironment::ANNA)),
            AccountId::of($realm->issuer(), Subject::of($person['sub'])),
            'the account Access registered by invitation is the one the person signs in as',
        );
        self::assertSame((string) $realm->issuer(), $client['iss']);
        self::assertSame(KeycloakEnvironment::serviceAccountOf('archim-erp-example'), $client['sub'], 'a machine client is its service account');
        self::assertContains('archim-party', (array) $person['aud']);
        self::assertContains('archim-party', (array) $client['aud']);
    }
}
