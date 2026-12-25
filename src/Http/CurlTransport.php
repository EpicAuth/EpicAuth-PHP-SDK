<?php

declare(strict_types=1);

namespace EpicAuth\Http;

use EpicAuth\Exceptions\NetworkException;

/**
 * Default zero-dependency HTTP transport backed by PHP ext-curl.
 */
final class CurlTransport implements TransportInterface
{
    public function postForm(
        string $url,
        string $encodedBody,
        int $timeoutSeconds,
        int $connectTimeoutSeconds,
    ): HttpResponse {
        if (!function_exists('curl_init')) {
            throw new NetworkException('PHP ext-curl is required for the default HTTP transport.');
        }

        $ch = curl_init($url);
        if ($ch === false) {
            throw new NetworkException('Failed to initialize cURL handle.');
        }

        /** @var array<string, string> $headers */
        $headers = [];

        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $encodedBody,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HTTPHEADER => [
                'Content-Type: application/x-www-form-urlencoded',
            ],
            CURLOPT_TIMEOUT => $timeoutSeconds,
            CURLOPT_CONNECTTIMEOUT => $connectTimeoutSeconds,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_HEADERFUNCTION => static function ($curl, string $headerLine) use (&$headers): int {
                $len = strlen($headerLine);
                $parts = explode(':', $headerLine, 2);
                if (count($parts) === 2) {
                    $headers[strtolower(trim($parts[0]))] = trim($parts[1]);
                }
                return $len;
            },
        ]);

        $body = curl_exec($ch);
        if (!is_string($body)) {
            $err = curl_error($ch);
            $errno = curl_errno($ch);
            curl_close($ch);
            throw new NetworkException(sprintf('HTTP request failed (cURL #%d): %s', $errno, $err));
        }

        $statusCode = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);

        return new HttpResponse($statusCode, $headers, $body);
    }
}
