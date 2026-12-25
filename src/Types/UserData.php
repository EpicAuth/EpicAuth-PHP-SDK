<?php

declare(strict_types=1);

namespace EpicAuth\Types;

/**
 * Immutable snapshot of an authenticated user's profile and subscription metadata.
 */
final readonly class UserData
{
    /**
     * @param list<Subscription> $subscriptions
     */
    public function __construct(
        public string $username,
        public string $ip,
        public string $hwid,
        public int $expires,
        public int $createDate,
        public int $lastLogin,
        public string $subscription,
        public array $subscriptions,
    ) {
    }

    public function withUsername(string $newUsername): self
    {
        return new self(
            username: $newUsername,
            ip: $this->ip,
            hwid: $this->hwid,
            expires: $this->expires,
            createDate: $this->createDate,
            lastLogin: $this->lastLogin,
            subscription: $this->subscription,
            subscriptions: $this->subscriptions,
        );
    }
}
