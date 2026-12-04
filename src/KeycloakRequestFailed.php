<?php

declare(strict_types=1);

namespace ArchIM\AccessKeycloak;

/**
 * Keycloak did not do what Access asked. The call is retried by Access's `access.provider_directory` channel, or the
 * command that made it fails; the message names the operation and Keycloak's status, never a person's address.
 */
final class KeycloakRequestFailed extends \RuntimeException
{
    public static function answered(string $operation, int $status): self
    {
        return new self(\sprintf('Keycloak refused to %s (HTTP %d)', $operation, $status));
    }

    public static function unreachable(string $operation, \Throwable $previous): self
    {
        return new self(\sprintf('Keycloak could not be reached to %s: %s', $operation, $previous->getMessage()), previous: $previous);
    }

    public static function notFound(string $operation, string $subject): self
    {
        return new self(\sprintf('Keycloak has no user %s to %s', $subject, $operation));
    }
}
