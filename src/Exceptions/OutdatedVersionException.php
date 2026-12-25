<?php

declare(strict_types=1);

namespace EpicAuth\Exceptions;

/**
 * Thrown when the application version is outdated ("invalidver").
 */
final class OutdatedVersionException extends ApiException
{
    public function __construct(
        public readonly ?string $downloadUrl = null,
        ?string $message = null,
    ) {
        $resolvedMessage = $message ?? ($downloadUrl !== null && $downloadUrl !== ''
            ? sprintf('Application version is outdated; download update at: %s', $downloadUrl)
            : 'Application version is outdated.');

        parent::__construct($resolvedMessage);
    }
}
