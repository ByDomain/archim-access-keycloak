<?php

declare(strict_types=1);

namespace ArchIM\AccessKeycloak;

use ArchIM\Access\PublishedLanguage\Issuer;
use Assert\Assertion;

/**
 * One Keycloak realm Access administers: where its administration API is reached, the confidential client Access
 * signs in with (a service account holding `realm-management`'s `manage-users` and `view-users`, with the
 * `kc-admin-api` client scope Keycloak's administration API requires), and how long an invitation stays valid.
 *
 * The server URL is where ArchIM reaches Keycloak (inside a deployment, often an internal host); the public URL is the
 * one in the tokens' `iss`, when it differs.
 */
final readonly class KeycloakRealm
{
    /** Seven days, Keycloak's default lifespan of the actions an administrator sends. */
    public const int DEFAULT_INVITATION_LIFESPAN = 604800;

    public function __construct(
        public string $serverUrl,
        public string $realm,
        public string $clientId,
        #[\SensitiveParameter]
        public string $clientSecret,
        public int $invitationLifespan = self::DEFAULT_INVITATION_LIFESPAN,
        public ?string $publicUrl = null,
    ) {
        Assertion::regex($serverUrl, '#^https?://[^\s]+[^/\s]$#D', 'The server URL of Keycloak is an http(s) URL without a trailing slash');
        Assertion::nullOrRegex($publicUrl, '#^https?://[^\s]+[^/\s]$#D', 'The public URL of Keycloak is an http(s) URL without a trailing slash');
        Assertion::regex($realm, '/^[A-Za-z0-9_-]+$/D', 'A Keycloak realm is named with letters, digits, "_" and "-"');
        Assertion::notBlank($clientId, 'The client Access signs in with is named');
        Assertion::notBlank($clientSecret, 'The client Access signs in with has a secret');
        Assertion::greaterThan($invitationLifespan, 0, 'An invitation stays valid for some seconds');
    }

    /** The issuer of the realm's tokens, which `ProviderDirectories` maps to this directory. */
    public function issuer(): Issuer
    {
        return Issuer::of(($this->publicUrl ?? $this->serverUrl) . '/realms/' . $this->realm);
    }

    public function tokenUrl(): string
    {
        return $this->serverUrl . '/realms/' . $this->realm . '/protocol/openid-connect/token';
    }

    public function usersUrl(): string
    {
        return $this->serverUrl . '/admin/realms/' . $this->realm . '/users';
    }
}
