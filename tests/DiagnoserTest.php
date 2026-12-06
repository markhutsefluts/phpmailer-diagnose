<?php

declare(strict_types=1);

namespace PHPMailerDiagnose\Tests;

use PHPMailerDiagnose\Check;
use PHPMailerDiagnose\Diagnoser;
use PHPMailerDiagnose\Report;
use PHPMailerDiagnose\Settings;
use PHPUnit\Framework\TestCase;

final class DiagnoserTest extends TestCase
{
    /** @var array<int, resource> */
    private $servers = [];

    /** @var string|null */
    private static $certfile;

    protected function tearDown(): void
    {
        foreach ($this->servers as $process) {
            proc_terminate($process);
            proc_close($process);
        }
        $this->servers = [];
    }

    public static function tearDownAfterClass(): void
    {
        if (self::$certfile && is_file(self::$certfile)) {
            unlink(self::$certfile);
        }
    }

    private function startServer(string $mode, string $certfile = ''): int
    {
        $process = proc_open(
            [PHP_BINARY, __DIR__ . '/fake-smtp-server.php', $mode, $certfile],
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes
        );
        self::assertIsResource($process);
        $this->servers[] = $process;
        $port = (int) fgets($pipes[1]);
        self::assertGreaterThan(0, $port, 'Fake SMTP server did not start');

        return $port;
    }

    private function settings(int $port, string $secure = Settings::SECURE_NONE): Settings
    {
        $settings = new Settings();
        $settings->host = '127.0.0.1';
        $settings->port = $port;
        $settings->secure = $secure;
        $settings->timeout = 2;

        return $settings;
    }

    private function check(Report $report, string $name): ?Check
    {
        $found = null;
        foreach ($report->checks() as $check) {
            if ($check->name === $name) {
                $found = $check;
            }
        }

        return $found;
    }

    public function testOutdatedPHPMailerIsFlagged(): void
    {
        self::assertTrue(Diagnoser::needsUpdate('6.12.0'));
        self::assertTrue(Diagnoser::needsUpdate('7.3.0'));
        self::assertFalse(Diagnoser::needsUpdate('7.4.0'));
        self::assertFalse(Diagnoser::needsUpdate('7.4.1'));
        self::assertFalse(Diagnoser::needsUpdate('8.0.0'));
        self::assertFalse(Diagnoser::needsUpdate('unknown'));

        $report = (new Diagnoser($this->settings($this->startServer('plain'))))->run();
        $flagged = false;
        foreach ($report->checks() as $check) {
            $flagged = $flagged || ('PHPMailer' === $check->name && Check::WARN === $check->status);
        }
        self::assertSame(Diagnoser::needsUpdate(\PHPMailer\PHPMailer\PHPMailer::VERSION), $flagged);
    }

    public function testEverythingPasses(): void
    {
        $settings = $this->settings($this->startServer('plain'));
        $settings->username = 'user';
        $settings->password = 'secret';
        $settings->from = 'me@example.com';
        $settings->to = 'you@example.com';

        $report = (new Diagnoser($settings))->run();

        self::assertFalse($report->hasFailures(), $report->toText());
        self::assertSame(Check::OK, $this->check($report, 'Login')->status);
        self::assertSame(Check::OK, $this->check($report, 'Recipient')->status);
        self::assertSame(Check::WARN, $this->check($report, 'STARTTLS')->status, 'Unencrypted session must be flagged');
    }

    public function testPasswordIsNeverInTheTranscript(): void
    {
        foreach (['PLAIN', 'LOGIN'] as $mechanism) {
            $settings = $this->settings($this->startServer('plain'));
            $settings->username = 'user';
            $settings->password = 'secret';
            $settings->authType = $mechanism;

            $report = (new Diagnoser($settings))->run();
            $json = (string) json_encode($report);

            self::assertSame(Check::OK, $this->check($report, 'Login')->status, $mechanism);
            self::assertStringNotContainsString('secret', $json, $mechanism);
            self::assertStringNotContainsString(base64_encode('secret'), $json, $mechanism);
            self::assertStringNotContainsString(base64_encode("\0user\0secret"), $json, $mechanism);
        }
    }

    public function testUnsupportedAuthType(): void
    {
        $settings = $this->settings($this->startServer('plain'));
        $settings->username = 'user';
        $settings->password = 'secret';
        $settings->authType = 'CRAM-MD5';

        $report = (new Diagnoser($settings))->run();

        self::assertSame(Check::FAIL, $this->check($report, 'Login')->status);
    }

    public function testWrongPasswordExplainsWhy(): void
    {
        $settings = $this->settings($this->startServer('plain'));
        $settings->username = 'user';
        $settings->password = 'wrong';

        $report = (new Diagnoser($settings))->run();
        $login = $this->check($report, 'Login');

        self::assertSame(Check::FAIL, $login->status);
        self::assertStringContainsString('535', $login->message);
        self::assertStringContainsString('rejected', implode(' ', $login->hints));
    }

    public function testRejectedSender(): void
    {
        $settings = $this->settings($this->startServer('plain'));
        $settings->username = 'user';
        $settings->password = 'secret';
        $settings->from = 'me@elsewhere.test';

        $report = (new Diagnoser($settings))->run();

        self::assertSame(Check::FAIL, $this->check($report, 'Sender')->status);
    }

    public function testRefusedConnection(): void
    {
        $server = stream_socket_server('tcp://127.0.0.1:0');
        $name = (string) stream_socket_get_name($server, false);
        fclose($server);
        $port = (int) substr($name, strrpos($name, ':') + 1);

        $report = (new Diagnoser($this->settings($port)))->run();
        $connection = $this->check($report, 'Connection');

        self::assertSame(Check::FAIL, $connection->status);
        self::assertStringContainsString('refused', implode(' ', $connection->hints));
    }

    public function testSilentServerSuggestsSmtps(): void
    {
        $report = (new Diagnoser($this->settings($this->startServer('silent'))))->run();
        $greeting = $this->check($report, 'Greeting');

        self::assertSame(Check::FAIL, $greeting->status);
        self::assertStringContainsString('SMTPS', implode(' ', $greeting->hints));
    }

    public function testBlockedClient(): void
    {
        $report = (new Diagnoser($this->settings($this->startServer('refuse'))))->run();
        $greeting = $this->check($report, 'Greeting');

        self::assertSame(Check::FAIL, $greeting->status);
        self::assertStringContainsString('554', $greeting->message);
    }

    public function testStartTlsWithSelfSignedCertificate(): void
    {
        $port = $this->startServer('starttls', self::certificate());

        $report = (new Diagnoser($this->settings($port, Settings::SECURE_STARTTLS)))->run();
        $tls = $this->check($report, 'TLS');

        self::assertNotNull($tls, $report->toText());
        self::assertSame(Check::FAIL, $tls->status);
        self::assertStringContainsString('self-signed', implode(' ', $tls->hints));
    }

    public function testStartTlsRequiredButNotOffered(): void
    {
        $report = (new Diagnoser($this->settings($this->startServer('plain'), Settings::SECURE_STARTTLS)))->run();

        self::assertSame(Check::FAIL, $this->check($report, 'STARTTLS')->status);
    }

    private static function certificate(): string
    {
        if (self::$certfile) {
            return self::$certfile;
        }
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $csr = openssl_csr_new(['commonName' => '127.0.0.1'], $key);
        $cert = openssl_csr_sign($csr, null, $key, 1);
        openssl_x509_export($cert, $certPem);
        openssl_pkey_export($key, $keyPem);
        self::$certfile = (string) tempnam(sys_get_temp_dir(), 'pmd');
        file_put_contents(self::$certfile, $certPem . $keyPem);

        return self::$certfile;
    }
}
