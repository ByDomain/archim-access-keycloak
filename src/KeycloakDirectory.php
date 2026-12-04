<?php

declare(strict_types=1);

namespace ArchIM\AccessKeycloak;

use ArchIM\Access\ProviderDirectory\ProviderDirectory;
use ArchIM\Access\PublishedLanguage\Subject;
use Symfony\Contracts\HttpClient\Exception\ExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use Symfony\Contracts\HttpClient\ResponseInterface;

/**
 * Access's provider directory over Keycloak's administration API (ADR 0017), for one realm. A user's subject is their
 * Keycloak id, the `sub` of their tokens.
 *
 * Every operation is idempotent, as the port requires:
 * - an invitation finds the user with the address, or creates them with the actions a new person must take (set a
 *   password, verify the address), and mails them the actions they still have to take; a user with none left, who can
 *   already sign in, gets no mail;
 * - disabling a user Keycloak no longer has changes nothing (they cannot sign in); enabling one, or sending them a
 *   credentials reset, fails.
 *
 * Access signs in with the client credentials grant; the token is kept until Keycloak refuses it, then taken again
 * once.
 */
final class KeycloakDirectory implements ProviderDirectory
{
    /** What a new person does before they first sign in. */
    public const array INVITATION_ACTIONS = ['UPDATE_PASSWORD', 'VERIFY_EMAIL'];

    public const array CREDENTIALS_RESET_ACTIONS = ['UPDATE_PASSWORD'];

    private ?string $token = null;

    public function __construct(
        private readonly HttpClientInterface $http,
        private readonly KeycloakRealm $realm,
    ) {}

    public function invite(#[\SensitiveParameter] string $email): Subject
    {
        $user = $this->userWithEmail($email);
        if ($user === null) {
            $response = $this->admin('POST', $this->realm->usersUrl(), 'create a user', [
                'json' => ['username' => $email, 'email' => $email, 'enabled' => true, 'requiredActions' => self::INVITATION_ACTIONS],
            ], [201, 409]);
            // 409: created meanwhile, by another invitation of the same address
            $user = $this->userWithEmail($email) ?? throw KeycloakRequestFailed::answered('find the user it created', $response->getStatusCode());
        }
        $subject = Subject::of($user['id']);
        if ($user['requiredActions'] !== []) {
            $this->sendActions($subject, $user['requiredActions'], 'send an invitation');
        }

        return $subject;
    }

    public function disable(Subject $subject): void
    {
        $this->admin('PUT', $this->userUrl($subject), 'disable a user', ['json' => ['enabled' => false]], [204, 404]);
    }

    public function enable(Subject $subject): void
    {
        $response = $this->admin('PUT', $this->userUrl($subject), 'enable a user', ['json' => ['enabled' => true]], [204, 404]);
        if ($response->getStatusCode() === 404) {
            throw KeycloakRequestFailed::notFound('enable', $subject->value);
        }
    }

    public function sendCredentialsReset(Subject $subject): void
    {
        $this->sendActions($subject, self::CREDENTIALS_RESET_ACTIONS, 'send a credentials reset');
    }

    /** @param list<string> $actions */
    private function sendActions(Subject $subject, array $actions, string $operation): void
    {
        $response = $this->admin('PUT', $this->userUrl($subject) . '/execute-actions-email', $operation, [
            'query' => ['lifespan' => $this->realm->invitationLifespan],
            'json' => $actions,
        ], [204, 404]);
        if ($response->getStatusCode() === 404) {
            throw KeycloakRequestFailed::notFound($operation, $subject->value);
        }
    }

    /** @return ?array{id: string, requiredActions: list<string>} */
    private function userWithEmail(#[\SensitiveParameter] string $email): ?array
    {
        $response = $this->admin('GET', $this->realm->usersUrl(), 'find a user', [
            'query' => ['email' => $email, 'exact' => 'true', 'briefRepresentation' => 'false'],
        ], [200]);
        // `exact` matches the whole address (Keycloak keeps addresses in lower case and compares them so), and an
        // address belongs to one user of a realm
        /** @var list<array{id: string, requiredActions?: list<string>}> $users */
        $users = $this->decoded($response, 'find a user');
        if ($users === []) {
            return null;
        }

        return ['id' => $users[0]['id'], 'requiredActions' => $users[0]['requiredActions'] ?? []];
    }

    private function userUrl(Subject $subject): string
    {
        return $this->realm->usersUrl() . '/' . rawurlencode($subject->value);
    }

    /**
     * A call to the administration API with Access's token, taken again once when Keycloak refuses it.
     *
     * @param array<string, mixed> $options
     * @param list<int>            $expected the statuses the operation handles
     */
    private function admin(string $method, string $url, string $operation, array $options, array $expected): ResponseInterface
    {
        $response = $this->send($method, $url, $operation, $options, $this->token ??= $this->signIn());
        if ($response->getStatusCode() === 401) {
            $response = $this->send($method, $url, $operation, $options, $this->token = $this->signIn());
        }
        if (!\in_array($response->getStatusCode(), $expected, true)) {
            throw KeycloakRequestFailed::answered($operation, $response->getStatusCode());
        }

        return $response;
    }

    /** @param array<string, mixed> $options */
    private function send(string $method, string $url, string $operation, array $options, string $token): ResponseInterface
    {
        try {
            $response = $this->http->request($method, $url, ['auth_bearer' => $token, ...$options]);
            $response->getStatusCode();

            return $response;
        } catch (ExceptionInterface $exception) {
            throw KeycloakRequestFailed::unreachable($operation, $exception);
        }
    }

    private function signIn(): string
    {
        try {
            $response = $this->http->request('POST', $this->realm->tokenUrl(), ['body' => [
                'grant_type' => 'client_credentials',
                'client_id' => $this->realm->clientId,
                'client_secret' => $this->realm->clientSecret,
            ]]);
            $status = $response->getStatusCode();
        } catch (ExceptionInterface $exception) {
            throw KeycloakRequestFailed::unreachable('sign in', $exception);
        }
        if ($status !== 200) {
            throw KeycloakRequestFailed::answered('sign in', $status);
        }
        $token = $this->decoded($response, 'sign in')['access_token'] ?? null;
        if (!\is_string($token) || $token === '') {
            throw KeycloakRequestFailed::answered('sign in without a token', $status);
        }

        return $token;
    }

    /** @return array<array-key, mixed> */
    private function decoded(ResponseInterface $response, string $operation): array
    {
        try {
            $decoded = json_decode($response->getContent(), true, flags: \JSON_THROW_ON_ERROR);
        } catch (\JsonException|ExceptionInterface $exception) {
            throw KeycloakRequestFailed::unreachable($operation, $exception);
        }
        if (!\is_array($decoded)) {
            throw KeycloakRequestFailed::answered($operation . ' with an answer it can read', $response->getStatusCode());
        }

        return $decoded;
    }
}
