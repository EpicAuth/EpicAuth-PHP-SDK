<?php

declare(strict_types=1);

namespace EpicAuth\Types;

/**
 * Immutable snapshot of a single message in an EpicAuth chat channel.
 */
final readonly class ChatMessage
{
    public function __construct(
        public string $author,
        public string $message,
        public int $timestamp,
    ) {
    }
}
