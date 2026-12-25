<?php

declare(strict_types=1);

namespace EpicAuth\Exceptions;

/**
 * Thrown when a session-bound method is called before Client::init().
 */
final class NotInitializedException extends EpicAuthException
{
    public function __construct(string $message = 'Client is not initialized; call init() first.')
    {
        parent::__construct($message);
    }
}
