<?php

declare(strict_types=1);

namespace ArchIM\AccessKeycloak;

use ArchIM\Access\PublishedLanguage\Subject;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\Exception\TransportException;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;

/**
 * The adapter's requests and how it reads Keycloak's answers, on a recorded conversation; the integration tests run
 * the same operations against Keycloak itself.
 */
final class KeycloakDirectoryTest extends TestCase
{
    private const string SERVER = 'https://id.example.com';

    private const string USERS = self::SERVER . '/admin/realms/archim/users';

    private const string USER_ID = '74d076da-0135-4444-938f-ea81150e547d';

    /** @var list<array{method: string, url: string, options: array<string, mixed>}> */
    private array $requests = [];

    #[Test]
    public function the_realm_names_its_issuer_and_endpoints(): void
    {
        $realm = self::realm();
        $public = new KeycloakRealm('http://keycloak:8080', 'archim', 'archim-access-directory', 'secret', publicUrl: self::SERVER);

        self::assertSame('https://id.example.com/realms/archim', (string) $realm->issuer());
        self::assertSame('https://id.example.com/realms/archim/protocol/openid-connect/token', $realm->tokenUrl());
        self::assertSame(self::USERS, $realm->usersUrl());
        self::assertSame('https://id.example.com/realms/archim', (string) $public->issuer(), 'the issuer is the public URL');
        self::assertSame('http://keycloak:8080/admin/realms/archim/users', $public->usersUrl(), 'the API is reached at the server URL');
        self::assertSame(KeycloakRealm::DEFAULT_INVITATION_LIFESPAN, $public->invitationLifespan);
        self::assertSame(604800, KeycloakRealm::DEFAULT_INVITATION_LIFESPAN);
        self::assertSame(1, new KeycloakRealm(self::SERVER, 'archim', 'c', 's', 1)->invitationLifespan, 'one second is some');
    }

    /** @return iterable<string, array{\Closure(): KeycloakRealm, string}> */
    public static function invalid_realm_provider(): iterable
    {
        yield 'a server URL that is not http(s)' => [static fn() => new KeycloakRealm('ftp://id.example.com', 'archim', 'c', 's'), 'The server URL of Keycloak is an http(s) URL without a trailing slash'];
        yield 'a server URL with a trailing slash' => [static fn() => new KeycloakRealm('https://id.example.com/', 'archim', 'c', 's'), 'The server URL of Keycloak is an http(s) URL without a trailing slash'];
        yield 'a public URL with a trailing slash' => [static fn() => new KeycloakRealm(self::SERVER, 'archim', 'c', 's', publicUrl: 'https://id.example.com/'), 'The public URL of Keycloak is an http(s) URL without a trailing slash'];
        yield 'a realm with a slash' => [static fn() => new KeycloakRealm(self::SERVER, 'arch/im', 'c', 's'), 'A Keycloak realm is named with letters, digits, "_" and "-"'];
        yield 'no client' => [static fn() => new KeycloakRealm(self::SERVER, 'archim', '', 's'), 'The client Access signs in with is named'];
        yield 'no secret' => [static fn() => new KeycloakRealm(self::SERVER, 'archim', 'c', ''), 'The client Access signs in with has a secret'];
        yield 'no lifespan' => [static fn() => new KeycloakRealm(self::SERVER, 'archim', 'c', 's', 0), 'An invitation stays valid for some seconds'];
    }

    /** @param \Closure(): KeycloakRealm $realm */
    #[Test]
    #[DataProvider('invalid_realm_provider')]
    public function a_realm_is_refused_when_access_could_not_reach_it(\Closure $realm, string $reason): void
    {
        $this->expectExceptionMessage($reason);

        $realm();
    }

    #[Test]
    public function a_new_person_is_created_and_mailed_the_actions_of_an_invitation(): void
    {
        $directory = $this->directory(
            self::token('first'),
            new MockResponse('[]'),
            new MockResponse('', ['http_code' => 201]),
            self::users(['id' => self::USER_ID, 'requiredActions' => ['UPDATE_PASSWORD', 'VERIFY_EMAIL']]),
            new MockResponse('', ['http_code' => 204]),
        );

        self::assertEquals(Subject::of(self::USER_ID), $directory->invite('anna@example.com'));

        self::assertSame([
            ['POST', 'https://id.example.com/realms/archim/protocol/openid-connect/token'],
            ['GET', self::USERS . '?email=anna@example.com&exact=true&briefRepresentation=false'],
            ['POST', self::USERS],
            ['GET', self::USERS . '?email=anna@example.com&exact=true&briefRepresentation=false'],
            ['PUT', self::USERS . '/' . self::USER_ID . '/execute-actions-email?lifespan=3600'],
        ], $this->sent());
        self::assertSame('grant_type=client_credentials&client_id=archim-access-directory&client_secret=directory-secret', $this->requests[0]['options']['body']);
        self::assertSame(['username' => 'anna@example.com', 'email' => 'anna@example.com', 'enabled' => true, 'requiredActions' => ['UPDATE_PASSWORD', 'VERIFY_EMAIL']], $this->json(2));
        self::assertSame(['UPDATE_PASSWORD', 'VERIFY_EMAIL'], $this->json(4));
        foreach (\array_slice($this->requests, 1) as $request) {
            self::assertContains('Authorization: Bearer first', $request['options']['headers'], 'every call of the API carries the token');
        }
    }

    #[Test]
    public function a_person_keycloak_has_is_mailed_only_the_actions_left_to_take(): void
    {
        $directory = $this->directory(self::token(), self::users(['id' => self::USER_ID, 'requiredActions' => ['VERIFY_EMAIL']]), new MockResponse('', ['http_code' => 204]));

        self::assertEquals(Subject::of(self::USER_ID), $directory->invite('anna@example.com'));

        self::assertSame(['VERIFY_EMAIL'], $this->json(2));
        self::assertCount(3, $this->requests, 'nobody is created');
    }

    #[Test]
    public function a_person_who_can_already_sign_in_gets_no_mail(): void
    {
        $directory = $this->directory(self::token(), self::users(['id' => self::USER_ID, 'requiredActions' => []]));

        self::assertEquals(Subject::of(self::USER_ID), $directory->invite('anna@example.com'));
        self::assertCount(2, $this->requests);

        $withoutActions = $this->directory(self::token(), self::users(['id' => self::USER_ID]));
        self::assertEquals(Subject::of(self::USER_ID), $withoutActions->invite('anna@example.com'));
        self::assertCount(2, $this->requests, 'an answer without required actions has none');
    }

    #[Test]
    public function a_person_created_meanwhile_by_another_invitation_is_found(): void
    {
        $directory = $this->directory(
            self::token(),
            new MockResponse('[]'),
            new MockResponse('{"errorMessage":"User exists with same email"}', ['http_code' => 409]),
            self::users(['id' => self::USER_ID, 'requiredActions' => ['UPDATE_PASSWORD']]),
            new MockResponse('', ['http_code' => 204]),
        );

        self::assertEquals(Subject::of(self::USER_ID), $directory->invite('anna@example.com'));
    }

    #[Test]
    public function an_address_keycloak_refuses_and_then_does_not_know_fails(): void
    {
        $directory = $this->directory(self::token(), new MockResponse('[]'), new MockResponse('', ['http_code' => 409]), new MockResponse('[]'));

        $this->expectException(KeycloakRequestFailed::class);
        $this->expectExceptionMessage('Keycloak refused to find the user it created (HTTP 409)');
        $directory->invite('anna@example.com');
    }

    #[Test]
    public function a_user_is_disabled_and_enabled(): void
    {
        $directory = $this->directory(self::token(), new MockResponse('', ['http_code' => 204]), new MockResponse('', ['http_code' => 204]));

        $directory->disable(Subject::of(self::USER_ID));
        $directory->enable(Subject::of(self::USER_ID));

        self::assertSame([
            ['POST', 'https://id.example.com/realms/archim/protocol/openid-connect/token'],
            ['PUT', self::USERS . '/' . self::USER_ID],
            ['PUT', self::USERS . '/' . self::USER_ID],
        ], $this->sent(), 'the token is taken once and kept');
        self::assertSame(['enabled' => false], $this->json(1));
        self::assertSame(['enabled' => true], $this->json(2));
    }

    #[Test]
    public function a_subject_is_encoded_in_the_path(): void
    {
        $directory = $this->directory(self::token(), new MockResponse('', ['http_code' => 204]));

        $directory->disable(Subject::of('a/b?c'));

        self::assertSame(self::USERS . '/a%2Fb%3Fc', $this->requests[1]['url']);
    }

    #[Test]
    public function disabling_a_user_keycloak_no_longer_has_changes_nothing(): void
    {
        $directory = $this->directory(self::token(), new MockResponse('{"error":"User not found"}', ['http_code' => 404]));

        $directory->disable(Subject::of(self::USER_ID));

        self::assertCount(2, $this->requests);
    }

    /** @return iterable<string, array{\Closure(KeycloakDirectory): void, string}> */
    public static function unknown_user_provider(): iterable
    {
        yield 'enabled' => [static fn(KeycloakDirectory $directory) => $directory->enable(Subject::of(self::USER_ID)), 'Keycloak has no user ' . self::USER_ID . ' to enable'];
        yield 'sent a credentials reset' => [static fn(KeycloakDirectory $directory) => $directory->sendCredentialsReset(Subject::of(self::USER_ID)), 'Keycloak has no user ' . self::USER_ID . ' to send a credentials reset'];
    }

    /** @param \Closure(KeycloakDirectory): void $call */
    #[Test]
    #[DataProvider('unknown_user_provider')]
    public function a_user_keycloak_does_not_have_cannot_be(\Closure $call, string $message): void
    {
        $directory = $this->directory(self::token(), new MockResponse('{"error":"User not found"}', ['http_code' => 404]));

        $this->expectException(KeycloakRequestFailed::class);
        $this->expectExceptionMessage($message);
        $call($directory);
    }

    #[Test]
    public function a_credentials_reset_mails_the_action_of_setting_a_password(): void
    {
        $directory = $this->directory(self::token(), new MockResponse('', ['http_code' => 204]));

        $directory->sendCredentialsReset(Subject::of(self::USER_ID));

        self::assertSame(['PUT', self::USERS . '/' . self::USER_ID . '/execute-actions-email?lifespan=3600'], $this->sent()[1]);
        self::assertSame(['UPDATE_PASSWORD'], $this->json(1));
    }

    #[Test]
    public function a_token_keycloak_refuses_is_taken_again_once(): void
    {
        $directory = $this->directory(
            self::token('expired'),
            new MockResponse('', ['http_code' => 401]),
            self::token('fresh'),
            new MockResponse('', ['http_code' => 204]),
            new MockResponse('', ['http_code' => 204]),
        );

        $directory->disable(Subject::of(self::USER_ID));
        $directory->enable(Subject::of(self::USER_ID));

        self::assertCount(5, $this->requests, 'the fresh token is kept');
        self::assertContains('Authorization: Bearer expired', $this->requests[1]['options']['headers']);
        self::assertContains('Authorization: Bearer fresh', $this->requests[3]['options']['headers']);
        self::assertContains('Authorization: Bearer fresh', $this->requests[4]['options']['headers']);
    }

    #[Test]
    public function a_token_refused_twice_fails(): void
    {
        $directory = $this->directory(self::token(), new MockResponse('', ['http_code' => 401]), self::token(), new MockResponse('', ['http_code' => 401]));

        $this->expectException(KeycloakRequestFailed::class);
        $this->expectExceptionMessage('Keycloak refused to disable a user (HTTP 401)');
        $directory->disable(Subject::of(self::USER_ID));
    }

    /** @return iterable<string, array{list<MockResponse>, string}> */
    public static function failure_provider(): iterable
    {
        yield 'a client Keycloak does not accept' => [[new MockResponse('{"error":"unauthorized_client"}', ['http_code' => 401])], 'Keycloak refused to sign in (HTTP 401)'];
        yield 'a sign-in without a token' => [[new MockResponse('{"token_type":"Bearer"}')], 'Keycloak refused to sign in without a token (HTTP 200)'];
        yield 'a sign-in with an empty token' => [[new MockResponse('{"access_token":""}')], 'Keycloak refused to sign in without a token (HTTP 200)'];
        yield 'a sign-in Keycloak answers with no JSON' => [[new MockResponse('<html>')], 'Keycloak could not be reached to sign in: Syntax error'];
        yield 'a sign-in answered with a JSON scalar' => [[new MockResponse('"token"')], 'Keycloak refused to sign in with an answer it can read (HTTP 200)'];
        yield 'Keycloak unreachable at sign-in' => [[new MockResponse(info: ['error' => 'Connection refused'])], 'Keycloak could not be reached to sign in: Connection refused'];
        yield 'a sign-in cut off while its answer is read' => [[new MockResponse(['{"access_token":', new TransportException('Connection reset')])], 'Keycloak could not be reached to sign in: Connection reset'];
        yield 'Keycloak unreachable for the API' => [[self::token(), new MockResponse(info: ['error' => 'Connection refused'])], 'Keycloak could not be reached to find a user: Connection refused'];
        yield 'a forbidden search' => [[self::token(), new MockResponse('', ['http_code' => 403])], 'Keycloak refused to find a user (HTTP 403)'];
        yield 'a creation Keycloak refuses' => [[self::token(), new MockResponse('[]'), new MockResponse('', ['http_code' => 400])], 'Keycloak refused to create a user (HTTP 400)'];
        yield 'an invitation Keycloak cannot mail' => [[self::token(), self::users(['id' => self::USER_ID, 'requiredActions' => ['UPDATE_PASSWORD']]), new MockResponse('', ['http_code' => 500])], 'Keycloak refused to send an invitation (HTTP 500)'];
    }

    /** @param list<MockResponse> $responses */
    #[Test]
    #[DataProvider('failure_provider')]
    public function an_invitation_fails_without_naming_the_address(array $responses, string $message): void
    {
        $directory = $this->directory(...$responses);

        $this->expectExceptionObject(new KeycloakRequestFailed($message));
        $directory->invite('anna@example.com');
    }

    #[Test]
    public function a_transport_failure_is_kept_as_the_cause(): void
    {
        $cause = new TransportException('Connection refused');
        $directory = new KeycloakDirectory(new MockHttpClient(static fn() => throw $cause), self::realm());

        $failed = null;
        try {
            $directory->disable(Subject::of(self::USER_ID));
        } catch (KeycloakRequestFailed $failed) {
        }

        self::assertSame($cause, $failed?->getPrevious());
    }

    private function directory(MockResponse ...$responses): KeycloakDirectory
    {
        $this->requests = [];
        $responses = array_values($responses);
        $http = new MockHttpClient(function (string $method, string $url, array $options) use (&$responses): MockResponse {
            $this->requests[] = ['method' => $method, 'url' => $url, 'options' => $options];

            return array_shift($responses) ?? throw new \LogicException(\sprintf('No answer left for %s %s', $method, $url));
        });

        return new KeycloakDirectory($http, self::realm());
    }

    /** @return list<array{string, string}> */
    private function sent(): array
    {
        return array_map(static fn(array $request): array => [$request['method'], $request['url']], $this->requests);
    }

    private function json(int $request): mixed
    {
        $body = $this->requests[$request]['options']['body'];
        self::assertIsString($body);

        return json_decode($body, true, flags: \JSON_THROW_ON_ERROR);
    }

    private static function realm(): KeycloakRealm
    {
        return new KeycloakRealm(self::SERVER, 'archim', 'archim-access-directory', 'directory-secret', 3600);
    }

    private static function token(string $token = 'token'): MockResponse
    {
        return new MockResponse(json_encode(['expires_in' => 300, 'token_type' => 'Bearer', 'access_token' => $token], \JSON_THROW_ON_ERROR));
    }

    /** @param array<string, mixed> ...$users */
    private static function users(array ...$users): MockResponse
    {
        return new MockResponse(json_encode(array_values($users), \JSON_THROW_ON_ERROR));
    }
}
