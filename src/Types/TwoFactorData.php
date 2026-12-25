<?php

declare(strict_types=1);

namespace EpicAuth\Types;

/**
 * Immutable snapshot of TOTP secret and QR code URI returned when enabling 2FA.
 */
final readonly class TwoFactorData
{
    public function __construct(
        public string $secretCode,
        public string $qrCode,
    ) {
    }
}
