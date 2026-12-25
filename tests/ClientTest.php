<?php

declare(strict_types=1);

namespace EpicAuth\Tests;

use EpicAuth\Client;
use EpicAuth\Crypto\SignatureVerifier;
use EpicAuth\Exceptions\AlreadyInitializedException;
use EpicAuth\Exceptions\ApiException;
use EpicAuth\Exceptions\BlacklistedException;
use EpicAuth\Exceptions\InvalidApplicationException;
use EpicAuth\Exceptions\NotInitializedException;
use EpicAuth\Exceptions\OutdatedVersionException;
use EpicAuth\Options;
use EpicAuth\Tests\Support\FakeTransport;
use EpicAuth\Types\AppData;
use EpicAuth\Types\UserData;
use Error;
use PHPUnit\Framework\TestCase;
use ReflectionClass;

final class ClientTest extends TestCase
{
    private function createClient(FakeTransport $transport, ?string $tokenPath = null): Client
    {
        return new Client(new Options(
            name: 'DemoApp',
            ownerId: 'owner_abc',
            version: '1.2.3',
            tokenPath: $tokenPath,
            publicKey: $transport->publicKeyHex,
            transport: $transport,
            clock: static fn (): int => $transport->clockTimestamp,
        ));
    }

    public function testInitSessionContinuityAndDebugRedaction(): void
    {
        $transport = new FakeTransport();
        $transport->enqueueSignedJson([
            'success' => true,
            'sessionid' => 'secret-session-xyz-999',
            'appinfo' => [
                'numUsers' => '42',
                'numOnlineUsers' => 'N/A',
                'numKeys' => 100,
                'version' => '1.2.3',
                'customerPanelLink' => 'https://epicauth.cc/panel/demo',
            ],
        ]);
        $transport->enqueueSignedJson([
            'success' => true,
            'message' => 'valid session',
        ]);

        $client = $this->createClient($transport);
        self::assertFalse($client->isInitialized());
        self::assertNull($client->appData());

        $client->init();
        self::assertTrue($client->isInitialized());
        self::assertTrue($client->checkInit());

        // AppData deserializes numeric strings and "N/A" safely.
        $appData = $client->appData();
        self::assertInstanceOf(AppData::class, $appData);
        self::assertSame(42, $appData->numUsers);
        self::assertSame(0, $appData->onlineUsers);
        self::assertSame(100, $appData->numKeys);
        self::assertSame('1.2.3', $appData->appVersion);
        self::assertSame('https://epicauth.cc/panel/demo', $appData->customerPanel);

        // __debugInfo and __toString never leak session ID.
        $debugOutput = var_export($client->__debugInfo(), true);
        self::assertStringNotContainsString('secret-session-xyz-999', $debugOutput);
        self::assertSame('[REDACTED]', $client->__debugInfo()['sessionId']);
        self::assertStringNotContainsString('secret-session-xyz-999', (string) $client);

        // Subsequent session-bound request attaches sessionid automatically.
        self::assertTrue($client->check());
        self::assertCount(2, $transport->requests);
        self::assertSame('init', $transport->requests[0]['params']['type']);
        self::assertSame('check', $transport->requests[1]['params']['type']);
        self::assertSame('secret-session-xyz-999', $transport->requests[1]['params']['sessionid']);
        self::assertSame('DemoApp', $transport->requests[1]['params']['name']);
        self::assertSame('owner_abc', $transport->requests[1]['params']['ownerid']);
    }

    public function testThrowsWhenCallingSessionMethodBeforeInit(): void
    {
        $transport = new FakeTransport();
        $client = $this->createClient($transport);

        $this->expectException(NotInitializedException::class);
        $client->check();
    }

    public function testThrowsWhenInitCalledTwice(): void
    {
        $transport = new FakeTransport();
        $transport->enqueueSignedJson(['success' => true, 'sessionid' => 'sid-1']);

        $client = $this->createClient($transport);
        $client->init();

        $this->expectException(AlreadyInitializedException::class);
        $client->init();
    }

    public function testInitHandlesOutdatedVersionAndInvalidApp(): void
    {
        $transport = new FakeTransport();
        $transport->enqueueSignedJson([
            'success' => false,
            'message' => 'invalidver',
            'download' => 'https://example.com/update.zip',
        ]);

        $client = $this->createClient($transport);
        try {
            $client->init();
            self::fail('Expected OutdatedVersionException.');
        } catch (OutdatedVersionException $e) {
            self::assertSame('https://example.com/update.zip', $e->downloadUrl);
        }

        $transport->enqueueRaw('EpicAuth_Invalid', 200);
        $this->expectException(InvalidApplicationException::class);
        $client->init();
    }

    public function testInitReadsTokenPathAndHashesToken(): void
    {
        $tmpFile = tempnam(sys_get_temp_dir(), 'epicauth_tok_');
        self::assertIsString($tmpFile);
        file_put_contents($tmpFile, "my-secret-token\n");

        try {
            $transport = new FakeTransport();
            $transport->enqueueSignedJson([
                'sucess' => true, // legacy server typo
                'sessionId' => 'camel-sid-123', // camelCase fallback
                'appInfo' => [ // camelCase fallback
                    'numUsers' => '7',
                    'numKeys' => 'N/A',
                    'numOnlineUsers' => 2,
                    'version' => '1.2.3',
                    'customerPanelLink' => '',
                ],
            ]);

            $client = $this->createClient($transport, tokenPath: $tmpFile);
            $client->init();

            self::assertTrue($client->isInitialized());
            self::assertSame('my-secret-token', $transport->requests[0]['params']['token']);
            self::assertSame(
                SignatureVerifier::sha256Hex('my-secret-token'),
                $transport->requests[0]['params']['thash'],
            );
            self::assertSame(7, $client->appData()?->numUsers);
            self::assertSame(0, $client->appData()?->numKeys);
        } finally {
            @unlink($tmpFile);
        }
    }

    public function testLicenseAuthPopulatesImmutableReadonlyUserData(): void
    {
        $transport = new FakeTransport();
        $transport->enqueueSignedJson(['success' => true, 'sessionid' => 'sid-auth']);
        $transport->enqueueSignedJson([
            'success' => true,
            'info' => [
                'username' => 'alice',
                'ip' => '127.0.0.1',
                'hwid' => null,
                'createdate' => '1700000000',
                'lastlogin' => 'N/A',
                'subscriptions' => [
                    [
                        'subscription' => 'pro',
                        'key' => 'KEY-123',
                        'expiry' => '1800000000',
                        'timeleft' => '9999',
                        'level' => '2',
                    ],
                ],
            ],
        ]);

        $client = $this->createClient($transport);
        $client->init();
        $user = $client->license('KEY-123', code: '654321', hwid: 'HWID-CUSTOM');

        self::assertTrue($client->isAuthenticated());
        self::assertSame('alice', $user->username);
        self::assertSame('N/A', $user->hwid);
        self::assertSame(1_800_000_000, $user->expires);
        self::assertSame(1_700_000_000, $user->createDate);
        self::assertSame(0, $user->lastLogin);
        self::assertSame('pro', $user->subscription);
        self::assertCount(1, $user->subscriptions);
        self::assertSame(9999, $user->subscriptions[0]->timeLeft);

        self::assertSame('654321', $transport->requests[1]['params']['code']);
        self::assertSame('HWID-CUSTOM', $transport->requests[1]['params']['hwid']);

        // Verify DTO immutability at runtime and via reflection.
        self::assertTrue((new ReflectionClass(UserData::class))->isReadOnly());
        self::assertTrue((new ReflectionClass(AppData::class))->isReadOnly());

        $this->expectException(Error::class);
        /** @phpstan-ignore-next-line */
        $user->username = 'mutated';
    }

    public function testCoreApiMethodsAndLogoutLifecycle(): void
    {
        $transport = new FakeTransport();
        // 1. init
        $transport->enqueueSignedJson(['success' => true, 'sessionid' => 'sid-core']);
        // 2. login
        $transport->enqueueSignedJson([
            'success' => true,
            'info' => [
                'username' => 'bob',
                'ip' => '10.0.0.1',
                'hwid' => 'HW-1',
                'createdate' => 1700000000,
                'lastlogin' => 1700000100,
                'subscriptions' => [[
                    'subscription' => 'default',
                    'key' => 'K1',
                    'expiry' => '1900000000',
                    'timeleft' => 1000,
                    'level' => '1',
                ]],
            ],
        ]);
        // 3. var
        $transport->enqueueSignedJson(['success' => true, 'message' => 'global-value']);
        // 4. setVar
        $transport->enqueueSignedJson(['success' => true]);
        // 5. getVar
        $transport->enqueueSignedJson(['success' => true, 'response' => 'dark']);
        // 6. file (signature-exempt)
        $transport->enqueueRawJson(['success' => true, 'contents' => "BIN\x00DATA"]);
        // 7. webhook
        $transport->enqueueSignedJson(['success' => true, 'response' => '{"ok":true}']);
        // 8. log (signature-exempt)
        $transport->enqueueRawJson(['success' => true]);
        // 9. fetchOnline (string count)
        $transport->enqueueSignedJson(['success' => true, 'users' => '15']);
        // 10. fetchStats
        $transport->enqueueSignedJson([
            'success' => true,
            'appinfo' => [
                'numUsers' => 50,
                'numKeys' => 75,
                'numOnlineUsers' => 15,
                'version' => '1.2.3',
                'customerPanelLink' => 'https://epicauth.cc/panel',
            ],
        ]);
        // 11. chatSend
        $transport->enqueueSignedJson(['success' => true]);
        // 12. chatGet
        $transport->enqueueSignedJson([
            'success' => true,
            'messages' => [
                ['author' => 'bob', 'message' => 'hello', 'timestamp' => '1700000200'],
            ],
        ]);
        // 13. changeUsername
        $transport->enqueueSignedJson(['success' => true]);
        // 14. enable2fa (signature-exempt)
        $transport->enqueueRawJson([
            'success' => true,
            '2fa' => ['secret_code' => 'JBSWY3DPEHPK3PXP', 'QRCode' => 'otpauth://totp/demo'],
        ]);
        // 15. disable2fa (signature-exempt)
        $transport->enqueueRawJson(['success' => true]);
        // 16. checkBlacklist (clean)
        $transport->enqueueSignedJson(['success' => false, 'message' => 'Client is not blacklisted']);
        // 17. checkBlacklist (blacklisted)
        $transport->enqueueSignedJson(['success' => true, 'message' => 'Client is blacklisted']);
        // 18. upgrade
        $transport->enqueueSignedJson(['success' => true, 'message' => 'Upgraded!']);
        // 19. ban
        $transport->enqueueSignedJson(['success' => true]);
        // 20. logout
        $transport->enqueueSignedJson(['success' => true]);

        $client = $this->createClient($transport);
        $client->init();
        $client->login('bob', 'secret-pass');

        self::assertSame('global-value', $client->var('cfg'));
        self::assertTrue($client->setVar('theme', 'dark'));
        self::assertSame('dark', $client->getVar('theme'));
        self::assertSame("BIN\x00DATA", $client->file('file-1'));
        self::assertSame('{"ok":true}', $client->webhook('wh-1', 'a=1', '{"x":1}', 'application/json'));
        self::assertTrue($client->log('user opened app'));
        self::assertSame(15, $client->fetchOnline());

        $stats = $client->fetchStats();
        self::assertSame(50, $stats->numUsers);
        self::assertSame(75, $stats->numKeys);

        self::assertTrue($client->chatSend('general', 'hello'));
        $messages = $client->chatGet('general');
        self::assertCount(1, $messages);
        self::assertSame('bob', $messages[0]->author);
        self::assertSame(1_700_000_200, $messages[0]->timestamp);

        $beforeUser = $client->userData();
        self::assertTrue($client->changeUsername('bobby'));
        self::assertSame('bob', $beforeUser?->username); // old snapshot untouched
        self::assertSame('bobby', $client->userData()?->username);

        $twoFa = $client->enable2fa();
        self::assertSame('JBSWY3DPEHPK3PXP', $twoFa?->secretCode);
        self::assertSame('otpauth://totp/demo', $twoFa?->qrCode);
        self::assertTrue($client->disable2fa('123456'));

        self::assertFalse($client->checkBlacklist('HW-1'));
        try {
            $client->checkBlacklist('HW-1');
            self::fail('Expected BlacklistedException.');
        } catch (BlacklistedException $e) {
            self::assertSame('Client is blacklisted', $e->getMessage());
        }

        self::assertSame('Upgraded!', $client->upgrade('bobby', 'KEY-UPGRADE'));
        self::assertTrue($client->ban());
        self::assertTrue($client->logout());

        self::assertFalse($client->isInitialized());
        self::assertFalse($client->isAuthenticated());
        self::assertNull($client->userData());
    }

    public function testLogoutClearsStateEvenOnApiError(): void
    {
        $transport = new FakeTransport();
        $transport->enqueueSignedJson(['success' => true, 'sessionid' => 'sid-err']);
        $transport->enqueueSignedJson(['success' => false, 'message' => 'session expired']);

        $client = $this->createClient($transport);
        $client->init();

        try {
            $client->logout();
            self::fail('Expected ApiException.');
        } catch (ApiException $e) {
            self::assertSame('session expired', $e->getMessage());
        }

        self::assertFalse($client->isInitialized());
        self::assertNull($client->userData());
    }
}
