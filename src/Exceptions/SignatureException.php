<?php

declare(strict_types=1);

namespace EpicAuth\Exceptions;

use Throwable;

/**
 * Thrown when Ed25519 signature verification or anti-replay timestamp checks fail.
 */
class SignatureException extends EpicAuthException
{
    public function __construct(
        string $message = 'Signature verification failed',
        public readonly ?int $clockDiff = null,
        int $code = 0,
        ?Throwable $previous = null,
    ) {
        parent::__construct($message, $code, $previous);
    }
}
