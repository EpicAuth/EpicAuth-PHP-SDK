<?php

declare(strict_types=1);

namespace EpicAuth\Exceptions;

/**
 * Thrown when a non-exempt response omits required Ed25519 signature headers.
 */
final class MissingSignatureHeadersException extends SignatureException
{
    public function __construct(string $message = 'Missing x-signature-ed25519 or x-signature-timestamp response headers.')
    {
        parent::__construct($message);
    }
}
