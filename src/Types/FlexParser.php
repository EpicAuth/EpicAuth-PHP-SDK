<?php

declare(strict_types=1);

namespace EpicAuth\Types;

/**
 * Internal resilient JSON value parser for EpicAuth API responses.
 *
 * Handles numeric strings, "N/A", null, integers, and floats safely without throwing.
 *
 * @internal
 */
final class FlexParser
{
    public static function toInt(mixed $value): int
    {
        if (is_int($value)) {
            return $value;
        }

        if (is_float($value)) {
            return (int) $value;
        }

        if (is_string($value)) {
            $trimmed = trim($value);
            if ($trimmed === '' || strcasecmp($trimmed, 'n/a') === 0 || strcasecmp($trimmed, 'null') === 0) {
                return 0;
            }
            if (is_numeric($trimmed)) {
                return (int) $trimmed;
            }
        }

        return 0;
    }

    public static function toNonNegativeInt(mixed $value): int
    {
        $parsed = self::toInt($value);
        return $parsed > 0 ? $parsed : 0;
    }

    public static function toString(mixed $value, string $default = ''): string
    {
        if (is_string($value)) {
            return $value;
        }

        if (is_int($value) || is_float($value)) {
            return (string) $value;
        }

        return $default;
    }
}
