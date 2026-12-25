<?php

declare(strict_types=1);

namespace EpicAuth\Tests;

use EpicAuth\Crypto\SignatureVerifier;
use EpicAuth\Exceptions\ClockDesyncException;
use EpicAuth\Exceptions\MissingSignatureHeadersException;
use EpicAuth\Exceptions\SignatureException;
use PHPUnit\Framework\TestCase;

final class SignatureVerifierTest extends TestCase
{
    public function testVerifiesValidEd25519SignatureWithinClockWindow(): void
    {
        $keypair = sodium_crypto_sign_keypair();
        $pubHex = bin2hex(sodium_crypto_sign_publickey($keypair));
        $secKey = sodium_crypto_sign_secretkey($keypair);

        $now = 1_700_000_000;
        $ts = (string) ($now - SignatureVerifier::MAX_CLOCK_DRIFT_SECONDS);
        $body = '{"success":true,"sessionid":"abc"}';
        $sigHex = bin2hex(sodium_crypto_sign_detached($ts . $body, $secKey));

        SignatureVerifier::verifyResponse(
            requestType: 'init',
            headers: [
                'X-Signature-Ed25519' => $sigHex,
                'X-Signature-Timestamp' => $ts,
            ],
            rawBody: $body,
            publicKeyHex: $pubHex,
            clock: static fn (): int => $now,
        );

        $this->addToAssertionCount(1);
    }

    public function testRejectsTamperedBody(): void
    {
        $keypair = sodium_crypto_sign_keypair();
        $pubHex = bin2hex(sodium_crypto_sign_publickey($keypair));
        $secKey = sodium_crypto_sign_secretkey($keypair);

        $now = 1_700_000_000;
        $ts = (string) $now;
        $sigHex = bin2hex(sodium_crypto_sign_detached($ts . '{"success":true}', $secKey));

        $this->expectException(SignatureException::class);
        SignatureVerifier::verifyResponse(
            requestType: 'check',
            headers: [
                'x-signature-ed25519' => $sigHex,
                'x-signature-timestamp' => $ts,
            ],
            rawBody: '{"success":false}',
            publicKeyHex: $pubHex,
            clock: static fn (): int => $now,
        );
    }

    public function testRejectsMissingHeaders(): void
    {
        $this->expectException(MissingSignatureHeadersException::class);
        SignatureVerifier::verifyResponse(
            requestType: 'init',
            headers: [],
            rawBody: '{"success":true}',
        );
    }

    public function testRejectsClockDesyncBeyond25Seconds(): void
    {
        $keypair = sodium_crypto_sign_keypair();
        $pubHex = bin2hex(sodium_crypto_sign_publickey($keypair));
        $secKey = sodium_crypto_sign_secretkey($keypair);

        $now = 1_700_000_000;
        $staleTs = (string) ($now - 26);
        $body = '{"success":true}';
        $sigHex = bin2hex(sodium_crypto_sign_detached($staleTs . $body, $secKey));

        try {
            SignatureVerifier::verifyResponse(
                requestType: 'init',
                headers: [
                    'x-signature-ed25519' => $sigHex,
                    'x-signature-timestamp' => $staleTs,
                ],
                rawBody: $body,
                publicKeyHex: $pubHex,
                clock: static fn (): int => $now,
            );
            self::fail('Expected ClockDesyncException to be thrown.');
        } catch (ClockDesyncException $e) {
            self::assertSame(26, $e->clockDiff);
        }
    }

    public function testSkipsSignatureForExemptRequestTypes(): void
    {
        foreach (['file', 'log', '2faenable', '2fadisable'] as $exemptType) {
            SignatureVerifier::verifyResponse(
                requestType: $exemptType,
                headers: [],
                rawBody: '{"success":true}',
            );
        }

        $this->addToAssertionCount(1);
    }

    public function testRejectsMalformedHex(): void
    {
        $this->expectException(SignatureException::class);
        SignatureVerifier::verifyDetached('not-hex', 'also-not-hex', 'payload');
    }
}
