<?php

declare(strict_types=1);

namespace EpicAuth\Exceptions;

/**
 * Thrown when Client::init() is called on an already-initialized client.
 */
final class AlreadyInitializedException extends EpicAuthException
{
    public function __construct(string $message = 'Client is already initialized.')
    {
        parent::__construct($message);
    }
}
