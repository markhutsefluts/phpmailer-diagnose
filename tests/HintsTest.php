<?php

declare(strict_types=1);

namespace PHPMailerDiagnose\Tests;

use PHPMailer\PHPMailer\PHPMailer;
use PHPMailerDiagnose\CertificateInfo;
use PHPMailerDiagnose\Check;
use PHPMailerDiagnose\Hints;
use PHPMailerDiagnose\Settings;
use PHPUnit\Framework\TestCase;

final class HintsTest extends TestCase
{
    public function testPortAndSecurityCombinations(): void
    {
        self::assertSame(Check::WARN, Hints::portAndSecurity(465, Settings::SECURE_STARTTLS)->status);
        self::assertSame(Check::WARN, Hints::portAndSecurity(587, Settings::SECURE_SMTPS)->status);
        self::assertSame(Check::INFO, Hints::portAndSecurity(25, Settings::SECURE_STARTTLS)->status);
        self::assertNull(Hints::portAndSecurity(587, Settings::SECURE_STARTTLS));
        self::assertNull(Hints::portAndSecurity(465, Settings::SECURE_SMTPS));
    }

    public function testProviderDetection(): void
    {
        self::assertSame('Gmail', Hints::provider('smtp.gmail.com')['name']);
        self::assertSame('Microsoft 365 / Outlook', Hints::provider('smtp.office365.com')['name']);
        self::assertSame('Amazon SES', Hints::provider('email-smtp.eu-west-1.amazonaws.com')['name']);
        self::assertNull(Hints::provider('mail.example.com'));
        self::assertNull(Hints::provider('notgmail.com'));
    }

    public function testAuthHints(): void
    {
        $gmail = implode(' ', Hints::authFailure(535, ['5.7.8 Username and Password not accepted'], 'smtp.gmail.com'));
        self::assertStringContainsString('App Password', $gmail);

        $microsoft = implode(' ', Hints::authFailure(535, ['5.7.139 Authentication unsuccessful, SmtpClientAuthentication is disabled'], 'smtp.office365.com'));
        self::assertStringContainsString('disabled', $microsoft);

        $tls = implode(' ', Hints::authFailure(530, ['5.7.0 Must issue a STARTTLS command first'], 'mail.example.com'));
        self::assertStringContainsString('ENCRYPTION_STARTTLS', $tls);
    }

    public function testConnectHints(): void
    {
        self::assertStringContainsString('refused', Hints::connectFailure(111, 'Connection refused', 587)[0]);
        self::assertStringContainsString('blocked', Hints::connectFailure(110, 'Connection timed out', 587)[0]);
    }

    public function testCertificateExplanations(): void
    {
        $now = 1800000000;
        $base = [
            'subject' => ['CN' => 'mail.example.com'],
            'issuer' => ['O' => 'Some CA', 'CN' => 'Some CA R1'],
            'extensions' => ['subjectAltName' => 'DNS:mail.example.com, DNS:*.example.net'],
            'validFrom_time_t' => $now - 86400,
            'validTo_time_t' => $now + 86400 * 30,
        ];

        self::assertTrue(CertificateInfo::matchesHost($base, 'smtp.example.net'));
        self::assertFalse(CertificateInfo::matchesHost($base, 'a.b.example.net'));
        self::assertStringContainsString('expired', CertificateInfo::explainFailure(['validTo_time_t' => $now - 10] + $base, 'mail.example.com', $now)[0]);
        self::assertStringContainsString('not for smtp.example.org', CertificateInfo::explainFailure($base, 'smtp.example.org', $now)[0]);
        self::assertStringContainsString('self-signed', CertificateInfo::explainFailure(['issuer' => $base['subject']] + $base, 'mail.example.com', $now)[0]);
        self::assertStringContainsString('CA certificates', CertificateInfo::explainFailure($base, 'mail.example.com', $now)[0]);
    }

    public function testSettingsFromMailer(): void
    {
        $mail = new PHPMailer();
        $mail->isSMTP();
        $mail->Host = 'ssl://smtp.example.com:2465;backup.example.com';
        $mail->Username = 'me';
        $mail->Password = 'pw';
        $mail->setFrom('me@example.com');

        $settings = Settings::fromMailer($mail);

        self::assertSame('smtp.example.com', $settings->host);
        self::assertSame(2465, $settings->port);
        self::assertSame(Settings::SECURE_SMTPS, $settings->secure);
        self::assertSame('me@example.com', $settings->from);
    }
}
