<?php

declare(strict_types=1);

namespace PHPMailerDiagnose;

use PHPMailer\PHPMailer\Exception as PHPMailerException;
use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\SMTP;

/**
 * Runs the SMTP checks one after another, the way PHPMailer would connect,
 * and stops at the first step that makes the following ones meaningless.
 */
final class Diagnoser
{
    /** @var Settings */
    private $settings;

    /** @var Report */
    private $report;

    /** @var SmtpProbe */
    private $probe;

    /** @var array<string, string> EHLO extensions, upper-case keyword => parameters */
    private $extensions = [];

    /** @var bool */
    private $encrypted = false;

    /** @var bool Send a real test message at the end */
    private $sendTest = false;

    public function __construct(Settings $settings)
    {
        $this->settings = $settings;
        $this->report = new Report();
        $this->probe = new SmtpProbe($settings->timeout);
    }

    public static function forMailer(PHPMailer $mail): self
    {
        return new self(Settings::fromMailer($mail));
    }

    /**
     * Also send a real message to the "to" address when every check passed.
     */
    public function withTestMessage(bool $send = true): self
    {
        $this->sendTest = $send;

        return $this;
    }

    public function run(): Report
    {
        try {
            $this->environment();
            if ($this->configuration() && $this->dns() && $this->connect() && $this->greeting() && $this->ehlo()
                && $this->tls() && $this->authenticate() && $this->envelope()) {
                $this->testMessage();
            }
        } finally {
            if ($this->probe->transcript()) {
                $this->probe->command('QUIT');
            }
            $this->probe->close();
            $this->report->setTranscript($this->probe->transcript());
        }

        return $this->report;
    }

    private function environment(): void
    {
        $version = defined(PHPMailer::class . '::VERSION') ? PHPMailer::VERSION : 'unknown';
        $this->report->add(Check::info('Environment', 'PHP ' . PHP_VERSION . ', PHPMailer ' . $version . ', ' . OPENSSL_VERSION_TEXT));
        if (!function_exists('stream_socket_client')) {
            $this->report->add(Check::warn(
                'Environment',
                'stream_socket_client() is disabled; PHPMailer falls back to fsockopen() without TLS options.',
                ['Ask your host to enable stream_socket_client.']
            ));
        }
        $cafile = (string) ini_get('openssl.cafile');
        $paths = openssl_get_cert_locations();
        $bundle = $cafile ?: (string) ($paths['default_cert_file'] ?? '');
        if ('' !== $bundle && !is_readable($bundle) && !is_dir((string) ($paths['default_cert_dir'] ?? ''))) {
            $this->report->add(Check::warn(
                'CA certificates',
                "The CA bundle {$bundle} is missing or unreadable, so no TLS certificate can be verified.",
                ['Install your system\'s ca-certificates package, or point openssl.cafile in php.ini to a current cacert.pem.']
            ));
        }
    }

    private function configuration(): bool
    {
        $s = $this->settings;
        if ('' === trim($s->host)) {
            $this->report->add(Check::fail('Configuration', 'No SMTP host set.', ['Set $mail->Host to your provider\'s SMTP server.']));

            return false;
        }
        if (!in_array($s->secure, [Settings::SECURE_NONE, Settings::SECURE_STARTTLS, Settings::SECURE_SMTPS], true)) {
            $this->report->add(Check::fail(
                'Configuration',
                "SMTPSecure \"{$s->secure}\" is not valid.",
                ['Use "" (none), PHPMailer::ENCRYPTION_STARTTLS ("tls") or PHPMailer::ENCRYPTION_SMTPS ("ssl").']
            ));

            return false;
        }
        $mode = ['' => 'no encryption' . ($s->autoTls ? ' (STARTTLS if offered)' : ''), 'tls' => 'STARTTLS', 'ssl' => 'SMTPS'][$s->secure];
        $provider = Hints::provider($s->host);
        $this->report->add(Check::info(
            'Configuration',
            "{$s->host}:{$s->port}, {$mode}" . ($s->username ? ", login as {$s->username}" : ', no login') . ($provider ? " ({$provider['name']})" : '')
        ));
        $portCheck = Hints::portAndSecurity($s->port, $s->secure);
        if ($portCheck) {
            $this->report->add($portCheck);
        }
        if (false === ($s->options['ssl']['verify_peer'] ?? true) || false === ($s->options['ssl']['verify_peer_name'] ?? true)) {
            $this->report->add(Check::warn(
                'Configuration',
                'Certificate verification is turned off in SMTPOptions.',
                ['This hides problems instead of solving them and allows interception. Fix the certificate issue and remove these options.']
            ));
        }

        return true;
    }

    private function dns(): bool
    {
        $host = $this->settings->host;
        if ($this->settings->hostIsIp()) {
            $this->report->add(Check::skip('DNS', 'Host is an IP address.'));

            return true;
        }
        $records = @dns_get_record($host, DNS_A | DNS_AAAA) ?: [];
        $addresses = [];
        foreach ($records as $record) {
            $addresses[] = $record['ip'] ?? $record['ipv6'] ?? '';
        }
        $addresses = array_values(array_filter($addresses));
        if (!$addresses) {
            $fallback = gethostbynamel($host);
            $addresses = $fallback ?: [];
        }
        if (!$addresses) {
            $hints = ['Check the spelling of Host. It must be a host name only, without "smtp://" or a path.'];
            if (preg_match('/^[^.]+$/', $host)) {
                $hints[] = 'The name has no dot; use the full host name, e.g. smtp.example.com.';
            }
            $this->report->add(Check::fail('DNS', "{$host} does not resolve to an IP address.", $hints));

            return false;
        }
        $this->report->add(Check::ok('DNS', "{$host} → " . implode(', ', array_slice($addresses, 0, 4))));

        return true;
    }

    private function connect(): bool
    {
        $s = $this->settings;
        $ssl = (array) ($s->options['ssl'] ?? []);
        $implicit = $s->usesImplicitTls();
        if ($this->probe->connect($s->host, $s->port, $implicit, $ssl)) {
            $this->encrypted = $implicit;
            $ms = (int) round($this->probe->connectTime * 1000);
            $this->report->add(Check::ok('Connection', "Connected to port {$s->port} in {$ms} ms" . ($implicit ? ', TLS established' : '') . '.'));
            if ($implicit) {
                $this->certificateChecks();
            }

            return true;
        }
        $error = $this->probe->errorText();
        if ($implicit) {
            //Find out whether TCP works and only TLS failed
            $tcp = new SmtpProbe(min($s->timeout, 10));
            if ($tcp->connect($s->host, $s->port, false)) {
                $tcp->close();
                $this->report->add(Check::ok('Connection', "TCP port {$s->port} is open."));
                $this->report->add(Check::fail('TLS', 'The TLS handshake failed: ' . $error, $this->tlsFailureHints(true)));

                return false;
            }
        }
        $this->report->add(Check::fail(
            'Connection',
            "Could not connect to {$s->host}:{$s->port}: " . ($error ?: 'no reason given'),
            array_merge(Hints::connectFailure($this->probe->errno, $error, $s->port), Hints::forProvider($s->host, 'connect'))
        ));

        return false;
    }

    private function greeting(): bool
    {
        [$code, $lines] = $this->probe->read();
        if (220 === $code) {
            $this->report->add(Check::ok('Greeting', '220 ' . ($lines[0] ?? '')));

            return true;
        }
        if (0 === $code) {
            $hints = ['The server accepted the connection but said nothing within the timeout.'];
            if (465 === $this->settings->port && !$this->settings->usesImplicitTls()) {
                $hints = ['Port 465 waits for a TLS handshake before it speaks. Set SMTPSecure = PHPMailer::ENCRYPTION_SMTPS ("ssl").'];
            } elseif (!$this->settings->usesImplicitTls()) {
                $hints[] = 'If this port expects SMTPS, set SMTPSecure = "ssl". Otherwise this may not be an SMTP server.';
            }
            $this->report->add(Check::fail('Greeting', 'No SMTP greeting received.', $hints));

            return false;
        }
        $this->report->add(Check::fail(
            'Greeting',
            "Server refused the session: {$code} " . implode(' ', $lines),
            ['The server rejects this client before any command, usually because the IP address is on a blocklist or not allowed. Ask the provider why.']
        ));

        return false;
    }

    private function ehlo(): bool
    {
        $name = $this->settings->helo ?: $this->clientName();
        [$code, $lines] = $this->probe->command('EHLO ' . $name);
        if (250 !== $code) {
            [$code, $lines] = $this->probe->command('HELO ' . $name);
            if (250 !== $code) {
                $this->report->add(Check::fail('EHLO', "Server rejected EHLO and HELO: {$code} " . implode(' ', $lines)));

                return false;
            }
            $this->extensions = [];
            $this->report->add(Check::warn('EHLO', 'Server only supports HELO: no STARTTLS and no AUTH.'));

            return true;
        }
        $this->extensions = [];
        foreach (array_slice($lines, 1) as $line) {
            $parts = explode(' ', trim($line), 2);
            $this->extensions[strtoupper($parts[0])] = $parts[1] ?? '';
        }
        $this->report->add(Check::ok('EHLO', 'Extensions: ' . (implode(', ', array_keys($this->extensions)) ?: 'none')));

        return true;
    }

    private function tls(): bool
    {
        $s = $this->settings;
        if ($this->encrypted) {
            return true;
        }
        $offered = array_key_exists('STARTTLS', $this->extensions);
        $wanted = Settings::SECURE_STARTTLS === $s->secure || ($s->autoTls && $offered && 'localhost' !== $s->host);
        if (!$offered) {
            if (Settings::SECURE_STARTTLS === $s->secure) {
                $this->report->add(Check::fail(
                    'STARTTLS',
                    'SMTPSecure is "tls", but the server does not offer STARTTLS on this port.',
                    ['Try port 587 (STARTTLS) or 465 with SMTPSecure = "ssl". Only turn encryption off for a server on your own machine or network.']
                ));

                return false;
            }
            $this->report->add(Check::warn('STARTTLS', 'Not offered: the login and the message will travel unencrypted.'));

            return true;
        }
        if (!$wanted) {
            $this->report->add(Check::warn(
                'STARTTLS',
                'Offered by the server, but not used because SMTPSecure is empty and SMTPAutoTLS is off.',
                ['Set SMTPSecure = PHPMailer::ENCRYPTION_STARTTLS to encrypt the login and the message.']
            ));

            return true;
        }
        [$code, $lines] = $this->probe->command('STARTTLS');
        if (220 !== $code) {
            $this->report->add(Check::fail('STARTTLS', "Server refused STARTTLS: {$code} " . implode(' ', $lines)));

            return false;
        }
        if (!$this->probe->startTls()) {
            $this->report->add(Check::fail('TLS', 'The TLS handshake failed: ' . $this->probe->errorText(), $this->tlsFailureHints(false)));

            return false;
        }
        $this->encrypted = true;
        $this->report->add(Check::ok('STARTTLS', 'Encryption started.'));
        $this->certificateChecks();

        return $this->ehlo();
    }

    private function certificateChecks(): void
    {
        $crypto = $this->probe->crypto();
        $cert = $this->probe->certificate();
        $summary = trim(($crypto['protocol'] ?? '') . ' ' . ($crypto['cipher_name'] ?? ''));
        if (!$cert) {
            $this->report->add(Check::ok('Certificate', 'Verified' . ($summary ? " ({$summary})" : '') . '.'));

            return;
        }
        $names = CertificateInfo::names($cert);
        $daysLeft = (int) floor(((int) ($cert['validTo_time_t'] ?? 0) - time()) / 86400);
        $issuer = CertificateInfo::issuerName($cert);
        $message = 'Valid for ' . implode(', ', array_slice($names, 0, 3)) . (count($names) > 3 ? ', …' : '')
            . ", issued by {$issuer}, expires in {$daysLeft} days" . ($summary ? ", {$summary}" : '') . '.';
        if (isset($crypto['protocol']) && in_array($crypto['protocol'], ['TLSv1', 'TLSv1.1'], true)) {
            $this->report->add(Check::warn('Certificate', $message, ["{$crypto['protocol']} is outdated; the provider should support TLS 1.2 or newer."]));
        } elseif ($daysLeft < 14) {
            $this->report->add(Check::warn('Certificate', $message, ['The certificate expires soon. Sending will fail once it has expired.']));
        } else {
            $this->report->add(Check::ok('Certificate', $message));
        }
    }

    /**
     * Reconnect without verification to see the certificate, and explain why it was rejected.
     *
     * @return string[]
     */
    private function tlsFailureHints(bool $implicit): array
    {
        $s = $this->settings;
        $probe = new SmtpProbe(min($s->timeout, 10));
        $insecure = ['verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true];
        $cert = null;
        if ($implicit) {
            if ($probe->connect($s->host, $s->port, true, $insecure)) {
                $cert = $probe->certificate();
            }
        } elseif ($probe->connect($s->host, $s->port, false, $insecure)) {
            $probe->read();
            $probe->command('EHLO ' . $this->clientName());
            [$code] = $probe->command('STARTTLS');
            if (220 === $code && $probe->startTls()) {
                $cert = $probe->certificate();
            }
        }
        $probe->close();
        if (!$cert) {
            return [
                'The server and PHP could not agree on a TLS version or cipher, or the connection was cut during the handshake.',
                'Very old PHP/OpenSSL versions cannot talk to modern servers; check the OpenSSL version above.',
            ];
        }

        return CertificateInfo::explainFailure($cert, $s->host);
    }

    private function authenticate(): bool
    {
        $s = $this->settings;
        $mechanisms = array_filter(explode(' ', strtoupper($this->extensions['AUTH'] ?? '')));
        if ('' === $s->username) {
            if ($mechanisms) {
                $this->report->add(Check::skip('Login', 'No username given; the server offers ' . implode(', ', $mechanisms) . '.'));
            } else {
                $this->report->add(Check::skip('Login', 'No username given.'));
            }

            return true;
        }
        if (!$mechanisms) {
            $hints = $this->encrypted ? [] : ['Many servers only offer AUTH after STARTTLS. Set SMTPSecure = "tls".'];
            $hints[] = 'If this server needs no login, set SMTPAuth = false.';
            $this->report->add(Check::fail('Login', 'The server does not offer AUTH here.', $hints));

            return false;
        }
        $mechanism = $this->chooseMechanism($mechanisms);
        if (null === $mechanism) {
            $this->report->add(Check::fail(
                'Login',
                "AuthType {$s->authType} is not offered; the server supports " . implode(', ', $mechanisms) . '.',
                ['Leave AuthType empty to let PHPMailer pick one.']
            ));

            return false;
        }
        if ('PLAIN' === $mechanism) {
            $token = base64_encode("\0" . $s->username . "\0" . $s->password);
            [$code, $lines] = $this->probe->command('AUTH PLAIN ' . $token, 'AUTH PLAIN [credentials hidden]');
        } elseif ('LOGIN' === $mechanism) {
            [$code, $lines] = $this->probe->command('AUTH LOGIN');
            if (334 === $code) {
                [$code, $lines] = $this->probe->command(base64_encode($s->username), '[username hidden]');
            }
            if (334 === $code) {
                [$code, $lines] = $this->probe->command(base64_encode($s->password), '[password hidden]');
            }
        } else {
            return $this->authenticateWithPHPMailer($mechanism);
        }
        if (235 === $code) {
            $this->report->add(Check::ok('Login', "Logged in as {$s->username} with {$mechanism}."));

            return true;
        }
        $this->report->add(Check::fail(
            'Login',
            "Login as {$s->username} failed: {$code} " . implode(' ', $lines),
            Hints::authFailure($code, $lines, $s->host)
        ));

        return false;
    }

    /**
     * For CRAM-MD5 and XOAUTH2, let PHPMailer's own SMTP class log in on a separate connection.
     */
    private function authenticateWithPHPMailer(string $mechanism): bool
    {
        $s = $this->settings;
        $smtp = new SMTP();
        $smtp->Timeout = $s->timeout;
        $prefix = $s->usesImplicitTls() ? 'ssl://' : '';
        $ok = $smtp->connect($prefix . $s->host, $s->port, $s->timeout, $s->options)
            && $smtp->hello($s->helo ?: $this->clientName())
            && ($s->usesImplicitTls() || !$this->encrypted || ($smtp->startTLS() && $smtp->hello($s->helo ?: $this->clientName())))
            && $smtp->authenticate($s->username, $s->password, $mechanism);
        $error = $smtp->getError();
        $smtp->quit();
        $smtp->close();
        if ($ok) {
            $this->report->add(Check::ok('Login', "Logged in as {$s->username} with {$mechanism} (via PHPMailer's SMTP class)."));

            return true;
        }
        $code = (int) ($error['smtp_code'] ?? 0);
        $this->report->add(Check::fail(
            'Login',
            "Login as {$s->username} with {$mechanism} failed: " . trim(($error['error'] ?? '') . ' ' . ($error['detail'] ?? '')),
            Hints::authFailure($code, [(string) ($error['detail'] ?? '')], $s->host)
        ));

        return false;
    }

    /**
     * @param string[] $offered
     */
    private function chooseMechanism(array $offered): ?string
    {
        $wanted = strtoupper($this->settings->authType);
        if ('' !== $wanted) {
            return in_array($wanted, $offered, true) ? $wanted : null;
        }
        //Same preference order as PHPMailer's SMTP::authenticate()
        foreach (['CRAM-MD5', 'LOGIN', 'PLAIN', 'XOAUTH2'] as $mechanism) {
            if (in_array($mechanism, $offered, true)) {
                return $mechanism;
            }
        }

        return null;
    }

    private function envelope(): bool
    {
        $s = $this->settings;
        if ('' === $s->from) {
            $this->report->add(Check::skip('Sender', 'No sender address given.'));

            return true;
        }
        [$code, $lines] = $this->probe->command('MAIL FROM:<' . $s->from . '>');
        if (250 !== $code) {
            $this->report->add(Check::fail('Sender', "{$s->from} refused: {$code} " . implode(' ', $lines), Hints::senderFailure($code, $lines, $s->host)));

            return false;
        }
        $this->report->add(Check::ok('Sender', "{$s->from} accepted."));
        if ('' === $s->to) {
            $this->report->add(Check::skip('Recipient', 'No recipient address given.'));
            $this->probe->command('RSET');

            return true;
        }
        [$code, $lines] = $this->probe->command('RCPT TO:<' . $s->to . '>');
        $this->probe->command('RSET');
        if (250 !== $code && 251 !== $code) {
            $this->report->add(Check::fail('Recipient', "{$s->to} refused: {$code} " . implode(' ', $lines), Hints::senderFailure($code, $lines, $s->host)));

            return false;
        }
        $this->report->add(Check::ok('Recipient', "{$s->to} accepted (nothing was sent)."));

        return true;
    }

    private function testMessage(): void
    {
        $s = $this->settings;
        if (!$this->sendTest) {
            return;
        }
        if ('' === $s->from || '' === $s->to) {
            $this->report->add(Check::skip('Test message', 'Needs both a sender and a recipient.'));

            return;
        }
        $mail = new PHPMailer(true);
        try {
            $mail->isSMTP();
            $mail->Host = $s->host;
            $mail->Port = $s->port;
            $mail->SMTPSecure = $s->secure;
            $mail->SMTPAutoTLS = $s->autoTls;
            $mail->SMTPAuth = '' !== $s->username;
            $mail->Username = $s->username;
            $mail->Password = $s->password;
            $mail->AuthType = $s->authType;
            $mail->Timeout = $s->timeout;
            $mail->SMTPOptions = $s->options;
            if ($s->helo) {
                $mail->Helo = $s->helo;
            }
            $mail->CharSet = PHPMailer::CHARSET_UTF8;
            $mail->setFrom($s->from);
            $mail->addAddress($s->to);
            $mail->Subject = 'PHPMailer diagnose test message';
            $mail->Body = "This test message was sent by phpmailer-diagnose to check the SMTP settings for {$s->host}.\n";
            $mail->send();
            $this->report->add(Check::ok('Test message', "Sent to {$s->to}, Message-ID " . $mail->getLastMessageID() . '.', [
                'If it does not arrive, check the spam folder, then the sender domain\'s SPF, DKIM and DMARC records.',
            ]));
        } catch (PHPMailerException $e) {
            $this->report->add(Check::fail('Test message', 'Sending failed: ' . $e->getMessage()));
        }
    }

    private function clientName(): string
    {
        $name = gethostname() ?: 'localhost.localdomain';

        return false === strpos($name, '.') ? 'localhost.localdomain' : $name;
    }
}
