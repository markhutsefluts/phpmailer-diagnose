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
    /** The first PHPMailer version without a known security problem */
    public const SECURE_PHPMAILER = '7.4.0';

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
    /**
     * Report in another language: en, nl, de, fr or es.
     */
    public function inLanguage(string $language): self
    {
        Translator::setLanguage($language);

        return $this;
    }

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

    /**
     * Whether this PHPMailer version has security problems that a newer version fixes.
     */
    public static function needsUpdate(string $version): bool
    {
        return (bool) preg_match('/^\d+\.\d+/', $version) && version_compare($version, self::SECURE_PHPMAILER, '<');
    }

    private function environment(): void
    {
        $version = defined(PHPMailer::class . '::VERSION') ? PHPMailer::VERSION : 'unknown';
        $this->report->add(Check::info('Environment', 'PHP ' . PHP_VERSION . ', PHPMailer ' . $version . ', ' . OPENSSL_VERSION_TEXT));
        if (self::needsUpdate($version)) {
            $this->report->add(Check::warn(
                'PHPMailer',
                self::t('PHPMailer {version} has known security problems that were fixed in {fixed}.', ['version' => $version, 'fixed' => self::SECURE_PHPMAILER]),
                [self::t('Update PHPMailer, for example with: composer update phpmailer/phpmailer')]
            ));
        }
        if (!function_exists('stream_socket_client')) {
            $this->report->add(Check::warn(
                'Environment',
                self::t('stream_socket_client() is disabled; PHPMailer falls back to fsockopen() without TLS options.'),
                [self::t('Ask your host to enable stream_socket_client.')]
            ));
        }
        $cafile = (string) ini_get('openssl.cafile');
        $paths = openssl_get_cert_locations();
        $bundle = $cafile ?: (string) ($paths['default_cert_file'] ?? '');
        if ('' !== $bundle && !is_readable($bundle) && !is_dir((string) ($paths['default_cert_dir'] ?? ''))) {
            $this->report->add(Check::warn(
                'CA certificates',
                self::t('The CA bundle {file} is missing or unreadable, so no TLS certificate can be verified.', ['file' => $bundle]),
                [self::t('Install your system\'s ca-certificates package, or point openssl.cafile in php.ini to a current cacert.pem.')]
            ));
        }
    }

    private function configuration(): bool
    {
        $s = $this->settings;
        if ('' === trim($s->host)) {
            $this->report->add(Check::fail('Configuration', self::t('No SMTP host set.'), [self::t('Set $mail->Host to your provider\'s SMTP server.')]));

            return false;
        }
        if (!in_array($s->secure, [Settings::SECURE_NONE, Settings::SECURE_STARTTLS, Settings::SECURE_SMTPS], true)) {
            $this->report->add(Check::fail(
                'Configuration',
                self::t('SMTPSecure "{secure}" is not valid.', ['secure' => $s->secure]),
                [self::t('Use "" (none), PHPMailer::ENCRYPTION_STARTTLS ("tls") or PHPMailer::ENCRYPTION_SMTPS ("ssl").')]
            ));

            return false;
        }
        $mode = ['' => self::t($s->autoTls ? 'no encryption (STARTTLS if offered)' : 'no encryption'), 'tls' => 'STARTTLS', 'ssl' => 'SMTPS'][$s->secure];
        $provider = Hints::provider($s->host);
        $this->report->add(Check::info(
            'Configuration',
            "{$s->host}:{$s->port}, {$mode}, " . ($s->username ? self::t('login as {user}', ['user' => $s->username]) : self::t('no login'))
                . ($provider ? " ({$provider['name']})" : '')
        ));
        $portCheck = Hints::portAndSecurity($s->port, $s->secure);
        if ($portCheck) {
            $this->report->add($portCheck);
        }
        if (false === ($s->options['ssl']['verify_peer'] ?? true) || false === ($s->options['ssl']['verify_peer_name'] ?? true)) {
            $this->report->add(Check::warn(
                'Configuration',
                self::t('Certificate verification is turned off in SMTPOptions.'),
                [self::t('This hides problems instead of solving them and allows interception. Fix the certificate issue and remove these options.')]
            ));
        }

        return true;
    }

    private function dns(): bool
    {
        $host = $this->settings->host;
        if ($this->settings->hostIsIp()) {
            $this->report->add(Check::skip('DNS', self::t('Host is an IP address.')));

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
            $hints = [self::t('Check the spelling of Host. It must be a host name only, without "smtp://" or a path.')];
            if (preg_match('/^[^.]+$/', $host)) {
                $hints[] = self::t('The name has no dot; use the full host name, e.g. smtp.example.com.');
            }
            $this->report->add(Check::fail('DNS', self::t('{host} does not resolve to an IP address.', ['host' => $host]), $hints));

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
            $this->report->add(Check::ok('Connection', self::t($implicit ? 'Connected to port {port} in {ms} ms, TLS established.' : 'Connected to port {port} in {ms} ms.', ['port' => $s->port, 'ms' => $ms])));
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
                $this->report->add(Check::ok('Connection', self::t('TCP port {port} is open.', ['port' => $s->port])));
                $this->report->add(Check::fail('TLS', self::t('The TLS handshake failed: {error}', ['error' => $error]), $this->tlsFailureHints(true)));

                return false;
            }
        }
        $this->report->add(Check::fail(
            'Connection',
            self::t('Could not connect to {host}:{port}: {error}', ['host' => $s->host, 'port' => $s->port, 'error' => $error ?: self::t('no reason given')]),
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
            $hints = [self::t('The server accepted the connection but said nothing within the timeout.')];
            if (465 === $this->settings->port && !$this->settings->usesImplicitTls()) {
                $hints = [self::t('Port 465 waits for a TLS handshake before it speaks. Set SMTPSecure = PHPMailer::ENCRYPTION_SMTPS ("ssl").')];
            } elseif (!$this->settings->usesImplicitTls()) {
                $hints[] = self::t('If this port expects SMTPS, set SMTPSecure = "ssl". Otherwise this may not be an SMTP server.');
            }
            $this->report->add(Check::fail('Greeting', self::t('No SMTP greeting received.'), $hints));

            return false;
        }
        $this->report->add(Check::fail(
            'Greeting',
            self::t('Server refused the session: {reply}', ['reply' => $code . ' ' . implode(' ', $lines)]),
            [self::t('The server rejects this client before any command, usually because the IP address is on a blocklist or not allowed. Ask the provider why.')]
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
                $this->report->add(Check::fail('EHLO', self::t('Server rejected EHLO and HELO: {reply}', ['reply' => $code . ' ' . implode(' ', $lines)])));

                return false;
            }
            $this->extensions = [];
            $this->report->add(Check::warn('EHLO', self::t('Server only supports HELO: no STARTTLS and no AUTH.')));

            return true;
        }
        $this->extensions = [];
        foreach (array_slice($lines, 1) as $line) {
            $parts = explode(' ', trim($line), 2);
            $this->extensions[strtoupper($parts[0])] = $parts[1] ?? '';
        }
        $this->report->add(Check::ok('EHLO', self::t('Extensions: {list}', ['list' => implode(', ', array_keys($this->extensions)) ?: self::t('none')])));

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
                    self::t('SMTPSecure is "tls", but the server does not offer STARTTLS on this port.'),
                    [self::t('Try port 587 (STARTTLS) or 465 with SMTPSecure = "ssl". Only turn encryption off for a server on your own machine or network.')]
                ));

                return false;
            }
            $this->report->add(Check::warn('STARTTLS', self::t('Not offered: the login and the message will travel unencrypted.')));

            return true;
        }
        if (!$wanted) {
            $this->report->add(Check::warn(
                'STARTTLS',
                self::t('Offered by the server, but not used because SMTPSecure is empty and SMTPAutoTLS is off.'),
                [self::t('Set SMTPSecure = PHPMailer::ENCRYPTION_STARTTLS to encrypt the login and the message.')]
            ));

            return true;
        }
        [$code, $lines] = $this->probe->command('STARTTLS');
        if (220 !== $code) {
            $this->report->add(Check::fail('STARTTLS', self::t('Server refused STARTTLS: {reply}', ['reply' => $code . ' ' . implode(' ', $lines)])));

            return false;
        }
        if (!$this->probe->startTls()) {
            $this->report->add(Check::fail('TLS', self::t('The TLS handshake failed: {error}', ['error' => $this->probe->errorText()]), $this->tlsFailureHints(false)));

            return false;
        }
        $this->encrypted = true;
        $this->report->add(Check::ok('STARTTLS', self::t('Encryption started.')));
        $this->certificateChecks();

        return $this->ehlo();
    }

    private function certificateChecks(): void
    {
        $crypto = $this->probe->crypto();
        $cert = $this->probe->certificate();
        $summary = trim(($crypto['protocol'] ?? '') . ' ' . ($crypto['cipher_name'] ?? ''));
        if (!$cert) {
            $this->report->add(Check::ok('Certificate', self::t('Verified') . ($summary ? " ({$summary})" : '') . '.'));

            return;
        }
        $names = CertificateInfo::names($cert);
        $daysLeft = (int) floor(((int) ($cert['validTo_time_t'] ?? 0) - time()) / 86400);
        $issuer = CertificateInfo::issuerName($cert);
        $message = self::t('Valid for {names}, issued by {issuer}, expires in {days} days', [
            'names' => implode(', ', array_slice($names, 0, 3)) . (count($names) > 3 ? ', …' : ''),
            'issuer' => $issuer,
            'days' => $daysLeft,
        ]) . ($summary ? ", {$summary}" : '') . '.';
        if (isset($crypto['protocol']) && in_array($crypto['protocol'], ['TLSv1', 'TLSv1.1'], true)) {
            $this->report->add(Check::warn('Certificate', $message, [self::t('{protocol} is outdated; the provider should support TLS 1.2 or newer.', ['protocol' => $crypto['protocol']])]));
        } elseif ($daysLeft < 14) {
            $this->report->add(Check::warn('Certificate', $message, [self::t('The certificate expires soon. Sending will fail once it has expired.')]));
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
        //A second connection fetches the certificate without verifying it; try twice, networks hiccup
        $cert = $this->fetchCertificate($implicit) ?? $this->fetchCertificate($implicit);
        if (!$cert) {
            return [
                self::t('The server and PHP could not agree on a TLS version or cipher, or the connection was cut during the handshake.'),
                self::t('The certificate could not be fetched for a closer look. Run the check again, or inspect it with: {command}', [
                    'command' => 'openssl s_client -connect ' . $s->host . ':' . $s->port . ' -servername ' . $s->host
                        . ($implicit ? '' : ' -starttls smtp'),
                ]),
                self::t('Very old PHP/OpenSSL versions cannot talk to modern servers; check the OpenSSL version above.'),
            ];
        }

        return CertificateInfo::explainFailure($cert, $s->host);
    }

    /**
     * Connect again without verification, only to read the certificate.
     */
    private function fetchCertificate(bool $implicit): ?array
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

        return $cert;
    }

    private function authenticate(): bool
    {
        $s = $this->settings;
        $mechanisms = array_filter(explode(' ', strtoupper($this->extensions['AUTH'] ?? '')));
        if ('' === $s->username) {
            if ($mechanisms) {
                $this->report->add(Check::skip('Login', self::t('No username given; the server offers {list}.', ['list' => implode(', ', $mechanisms)])));
            } else {
                $this->report->add(Check::skip('Login', self::t('No username given.')));
            }

            return true;
        }
        if (!$mechanisms) {
            $hints = $this->encrypted ? [] : [self::t('Many servers only offer AUTH after STARTTLS. Set SMTPSecure = "tls".')];
            $hints[] = self::t('If this server needs no login, set SMTPAuth = false.');
            $this->report->add(Check::fail('Login', self::t('The server does not offer AUTH here.'), $hints));

            return false;
        }
        $mechanism = $this->chooseMechanism($mechanisms);
        if (null === $mechanism) {
            $this->report->add(Check::fail(
                'Login',
                self::t('AuthType {type} is not offered; the server supports {list}.', ['type' => $s->authType, 'list' => implode(', ', $mechanisms)]),
                [self::t('Leave AuthType empty to let PHPMailer pick one.')]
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
            $this->report->add(Check::ok('Login', self::t('Logged in as {user} with {mechanism}.', ['user' => $s->username, 'mechanism' => $mechanism])));

            return true;
        }
        $this->report->add(Check::fail(
            'Login',
            self::t('Login as {user} failed: {reply}', ['user' => $s->username, 'reply' => $code . ' ' . implode(' ', $lines)]),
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
            $this->report->add(Check::ok('Login', self::t('Logged in as {user} with {mechanism}.', ['user' => $s->username, 'mechanism' => $mechanism])));

            return true;
        }
        $code = (int) ($error['smtp_code'] ?? 0);
        $this->report->add(Check::fail(
            'Login',
            self::t('Login as {user} failed: {reply}', ['user' => $s->username, 'reply' => trim(($error['error'] ?? '') . ' ' . ($error['detail'] ?? ''))]),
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
            $this->report->add(Check::skip('Sender', self::t('No sender address given.')));

            return true;
        }
        [$code, $lines] = $this->probe->command('MAIL FROM:<' . $s->from . '>');
        if (250 !== $code) {
            $this->report->add(Check::fail('Sender', self::t('{address} refused: {reply}', ['address' => $s->from, 'reply' => $code . ' ' . implode(' ', $lines)]), Hints::senderFailure($code, $lines, $s->host)));

            return false;
        }
        $this->report->add(Check::ok('Sender', self::t('{address} accepted.', ['address' => $s->from])));
        if ('' === $s->to) {
            $this->report->add(Check::skip('Recipient', self::t('No recipient address given.')));
            $this->probe->command('RSET');

            return true;
        }
        [$code, $lines] = $this->probe->command('RCPT TO:<' . $s->to . '>');
        $this->probe->command('RSET');
        if (250 !== $code && 251 !== $code) {
            $this->report->add(Check::fail('Recipient', self::t('{address} refused: {reply}', ['address' => $s->to, 'reply' => $code . ' ' . implode(' ', $lines)]), Hints::senderFailure($code, $lines, $s->host)));

            return false;
        }
        $this->report->add(Check::ok('Recipient', self::t('{address} accepted (nothing was sent).', ['address' => $s->to])));

        return true;
    }

    private function testMessage(): void
    {
        $s = $this->settings;
        if (!$this->sendTest) {
            return;
        }
        if ('' === $s->from || '' === $s->to) {
            $this->report->add(Check::skip('Test message', self::t('Needs both a sender and a recipient.')));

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
            $mail->Subject = self::t('PHPMailer diagnose test message');
            $mail->Body = self::t('This test message was sent by phpmailer-diagnose to check the SMTP settings for {host}.', ['host' => $s->host]) . "\n";
            $mail->send();
            $this->report->add(Check::ok('Test message', self::t('Sent to {address}, Message-ID {id}.', ['address' => $s->to, 'id' => $mail->getLastMessageID()]), [
                self::t('If it does not arrive, check the spam folder, then the sender domain\'s SPF, DKIM and DMARC records.'),
            ]));
        } catch (PHPMailerException $e) {
            $this->report->add(Check::fail('Test message', self::t('Sending failed: {error}', ['error' => $e->getMessage()])));
        }
    }

    /**
     * @param array<string, string|int> $vars
     */
    private static function t(string $message, array $vars = []): string
    {
        return Translator::t($message, $vars);
    }

    private function clientName(): string
    {
        $name = gethostname() ?: 'localhost.localdomain';

        return false === strpos($name, '.') ? 'localhost.localdomain' : $name;
    }
}
