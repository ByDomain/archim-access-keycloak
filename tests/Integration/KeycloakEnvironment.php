<?php

declare(strict_types=1);

namespace ArchIM\AccessKeycloak\Integration;

use ArchIM\AccessKeycloak\KeycloakDirectory;
use ArchIM\AccessKeycloak\KeycloakRealm;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\HttpClient;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * The Keycloak of `compose.yaml` with the realm `archim` imported from `docker/keycloak`, and the Mailpit its mail goes
 * to: `KEYCLOAK_URL` and `MAILPIT_URL` override where they are. The realm outlives a test, so each test invites
 * addresses of its own.
 */
final class KeycloakEnvironment
{
    public const string REALM = 'archim';

    /** A person of the imported realm who can sign in. */
    public const string ANNA = 'anna@example.com';

    public const string ANNA_PASSWORD = 'anna-password';

    public static function keycloakUrl(): string
    {
        return getenv('KEYCLOAK_URL') ?: 'http://localhost:55480';
    }

    public static function mailpitUrl(): string
    {
        return getenv('MAILPIT_URL') ?: 'http://localhost:55025';
    }

    /** Skips the test locally (fails it in CI) when Keycloak or Mailpit is not reachable. */
    public static function require(TestCase $test): void
    {
        foreach ([self::keycloakUrl() . '/realms/' . self::REALM, self::mailpitUrl() . '/livez'] as $url) {
            try {
                self::http()->request('GET', $url)->getStatusCode();
            } catch (\Throwable $exception) {
                if (getenv('CI') !== false) {
                    TestCase::fail(\sprintf('%s is not available in CI: %s', $url, $exception->getMessage()));
                }
                TestCase::markTestSkipped(\sprintf('%s is not available: %s', $url, $exception->getMessage()));
            }
        }
    }

    public static function realm(string $secret = 'archim-access-directory-secret'): KeycloakRealm
    {
        return new KeycloakRealm(self::keycloakUrl(), self::REALM, 'archim-access-directory', $secret);
    }

    public static function directory(): KeycloakDirectory
    {
        return new KeycloakDirectory(self::http(), self::realm());
    }

    /** An address no test used before. */
    public static function newAddress(string $name): string
    {
        return \sprintf('%s-%s@example.com', $name, bin2hex(random_bytes(6)));
    }

    /**
     * The user as Keycloak's administration API shows them, through the master realm's administrator.
     *
     * @return array{id: string, email: string, enabled: bool, requiredActions: list<string>}
     */
    public static function user(string $id): array
    {
        $user = self::http()->request('GET', self::keycloakUrl() . '/admin/realms/' . self::REALM . '/users/' . $id, ['auth_bearer' => self::administratorToken()])->toArray();

        return ['id' => $user['id'], 'email' => $user['email'], 'enabled' => $user['enabled'], 'requiredActions' => $user['requiredActions'] ?? []];
    }

    /** @return array<string, mixed> the claims of an access token the realm issued */
    public static function passwordToken(string $username, string $password): array
    {
        return self::claims(self::http()->request('POST', self::keycloakUrl() . '/realms/' . self::REALM . '/protocol/openid-connect/token', ['body' => [
            'grant_type' => 'password', 'client_id' => 'archim-test', 'username' => $username, 'password' => $password,
        ]])->toArray()['access_token']);
    }

    /** @return array<string, mixed> the claims of a machine client's access token */
    public static function clientToken(string $clientId, string $secret): array
    {
        return self::claims(self::http()->request('POST', self::keycloakUrl() . '/realms/' . self::REALM . '/protocol/openid-connect/token', ['body' => [
            'grant_type' => 'client_credentials', 'client_id' => $clientId, 'client_secret' => $secret,
        ]])->toArray()['access_token']);
    }

    /** The id of a machine client's service account, the subject of its tokens. */
    public static function serviceAccountOf(string $clientId): string
    {
        $token = self::administratorToken();
        $base = self::keycloakUrl() . '/admin/realms/' . self::REALM;
        $client = self::http()->request('GET', $base . '/clients', ['auth_bearer' => $token, 'query' => ['clientId' => $clientId]])->toArray()[0]['id'];

        return self::http()->request('GET', $base . '/clients/' . $client . '/service-account-user', ['auth_bearer' => $token])->toArray()['id'];
    }

    /**
     * The subjects of the mails Mailpit holds for the address, newest first.
     *
     * @return list<string>
     */
    public static function mailsTo(string $address): array
    {
        $found = self::http()->request('GET', self::mailpitUrl() . '/api/v1/search', ['query' => ['query' => \sprintf('to:"%s"', $address)]])->toArray();

        return array_map(static fn(array $message): string => $message['Subject'], $found['messages']);
    }

    /** @return array<string, mixed> */
    public static function claims(string $token): array
    {
        $payload = explode('.', $token)[1];

        return json_decode(base64_decode(strtr($payload, '-_', '+/'), true) ?: '', true, flags: \JSON_THROW_ON_ERROR);
    }

    private static function administratorToken(): string
    {
        return self::http()->request('POST', self::keycloakUrl() . '/realms/master/protocol/openid-connect/token', ['body' => [
            'grant_type' => 'password', 'client_id' => 'admin-cli', 'username' => 'admin', 'password' => 'admin',
        ]])->toArray()['access_token'];
    }

    private static function http(): HttpClientInterface
    {
        return HttpClient::create(['timeout' => 10]);
    }
}
