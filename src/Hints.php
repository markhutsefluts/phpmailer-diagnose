<?php

declare(strict_types=1);

namespace PHPMailerDiagnose;

/**
 * Plain-language explanations for common SMTP problems.
 */
final class Hints
{
    /**
     * Provider-specific advice, keyed by a pattern matched against the host name.
     *
     * @var array<string, array{name:string, connect:string[], auth:string[], sender:string[]}>
     */
    private const PROVIDERS = [
        '/(^|\.)(smtp\.)?gmail\.com$|(^|\.)googlemail\.com$/i' => [
            'name' => 'Gmail',
            'connect' => ['Gmail accepts port 587 with STARTTLS (SMTPSecure = tls) or port 465 with SMTPS (SMTPSecure = ssl).'],
            'auth' => [
                'Gmail no longer accepts your normal account password over SMTP. Turn on 2-Step Verification and create an App Password, or use XOAUTH2.',
                'Google Workspace admins can block SMTP access for the whole domain.',
            ],
            'sender' => ['Gmail rewrites the sender to the authenticated account unless the address is added as a "Send mail as" alias.'],
        ],
        '/(^|\.)office365\.com$|(^|\.)outlook\.com$|(^|\.)hotmail\.com$|(^|\.)live\.com$/i' => [
            'name' => 'Microsoft 365 / Outlook',
            'connect' => ['Microsoft 365 uses smtp.office365.com, port 587, STARTTLS (SMTPSecure = tls).'],
            'auth' => [
                'SMTP AUTH is disabled by default in Microsoft 365. An admin has to enable "Authenticated SMTP" for this mailbox, and Security Defaults must allow it.',
                'Microsoft is retiring basic authentication for SMTP. Use XOAUTH2 (see PHPMailer\'s OAuth examples) for a lasting solution.',
            ],
            'sender' => ['The sender must be the authenticated mailbox, or one it has "Send As" permission for.'],
        ],
        '/(^|\.)smtp2go\.com$/i' => [
            'name' => 'SMTP2GO',
            'connect' => ['SMTP2GO listens on ports 2525, 8025, 587 and 80 (STARTTLS) and 465 (SMTPS); try 2525 if your host blocks 587.'],
            'auth' => ['Use an SMTP user created under Sending > SMTP Users, not your SMTP2GO login.'],
            'sender' => ['The sender domain or address has to be verified under Sending > Verified Senders.'],
        ],
        '/^email-smtp\.[a-z0-9-]+\.amazonaws\.com$/i' => [
            'name' => 'Amazon SES',
            'connect' => ['Amazon SES uses port 587 (STARTTLS) or 465 (SMTPS); EC2 instances may have port 25 throttled.'],
            'auth' => ['Use SES SMTP credentials (created in the SES console), not your IAM access keys, and use the endpoint of the region they belong to.'],
            'sender' => ['The sender address or domain must be verified in SES, and in sandbox mode recipients must be verified too.'],
        ],
        '/(^|\.)sendgrid\.net$/i' => [
            'name' => 'SendGrid',
            'connect' => ['SendGrid uses port 587 (STARTTLS) or 465 (SMTPS).'],
            'auth' => ['The username is literally "apikey" and the password is an API key with Mail Send permission.'],
            'sender' => ['The sender must be a verified Sender Identity or belong to an authenticated domain.'],
        ],
        '/(^|\.)mailgun\.org$/i' => [
            'name' => 'Mailgun',
            'connect' => ['Mailgun uses port 587 (STARTTLS) or 465 (SMTPS); EU accounts use smtp.eu.mailgun.org.'],
            'auth' => ['Use the SMTP credentials of the sending domain (Domain settings > SMTP credentials).'],
            'sender' => ['Send from an address on the Mailgun domain the credentials belong to.'],
        ],
    ];

    /**
     * @return array{name:string, connect:string[], auth:string[], sender:string[]}|null
     */
    public static function provider(string $host): ?array
    {
        foreach (self::PROVIDERS as $pattern => $hints) {
            if (preg_match($pattern, $host)) {
                return $hints;
            }
        }

        return null;
    }

    /**
     * @return string[]
     */
    public static function forProvider(string $host, string $topic): array
    {
        $provider = self::provider($host);

        return array_map([Translator::class, 't'], $provider[$topic] ?? []);
    }

    /**
     * Advice about the combination of port and encryption.
     *
     * @return Check|null A warning, or null when the combination is usual
     */
    public static function portAndSecurity(int $port, string $secure): ?Check
    {
        if (465 === $port && Settings::SECURE_SMTPS !== $secure) {
            return Check::warn(
                'Port and encryption',
                Translator::t('Port 465 normally expects TLS from the first byte (SMTPS), but SMTPSecure is "{secure}".', ['secure' => $secure]),
                [Translator::t('Use SMTPSecure = PHPMailer::ENCRYPTION_SMTPS ("ssl") with port 465, or port 587 with ENCRYPTION_STARTTLS ("tls").')]
            );
        }
        if (Settings::SECURE_SMTPS === $secure && in_array($port, [25, 587, 2525], true)) {
            return Check::warn(
                'Port and encryption',
                Translator::t('SMTPSecure is "ssl" (SMTPS), but port {port} normally uses STARTTLS.', ['port' => $port]),
                [Translator::t('Use SMTPSecure = PHPMailer::ENCRYPTION_STARTTLS ("tls") with port {port}, or port 465 with "ssl".', ['port' => $port])]
            );
        }
        if (25 === $port) {
            return Check::info(
                'Port and encryption',
                Translator::t('Port 25 is meant for server-to-server delivery and is blocked by many hosting and cloud providers.'),
                [Translator::t('To send through a mail provider, use the submission port 587 (or 465).')]
            );
        }

        return null;
    }

    /**
     * Explain why a TCP connection failed.
     *
     * @return string[]
     */
    public static function connectFailure(int $errno, string $errorText, int $port): array
    {
        $text = strtolower($errorText);
        if (111 === $errno || 61 === $errno || 10061 === $errno || false !== strpos($text, 'refused')) {
            return [
                Translator::t('The server actively refused port {port}: nothing listens there, or a firewall rejects it.', ['port' => $port]),
                Translator::t('Check the port number, and whether the provider supports this port.'),
            ];
        }
        if (110 === $errno || 60 === $errno || 10060 === $errno || false !== strpos($text, 'timed out')) {
            return [
                Translator::t('No answer on port {port}. Outgoing SMTP ports are often blocked by hosting providers and cloud platforms.', ['port' => $port]),
                Translator::t('Test from the same server with: nc -vz <host> {port}. If that also hangs, ask your host to open the port, or use another port the provider offers (587, 465, 2525).', ['port' => $port]),
            ];
        }
        if (false !== strpos($text, 'getaddrinfo') || false !== strpos($text, 'name or service not known')
            || false !== strpos($text, 'no such host')) {
            return [Translator::t('The host name could not be resolved. Check for typos in Host.')];
        }
        if (false !== strpos($text, 'unreachable')) {
            return [Translator::t('The network route to the server is missing. The server may have no working IPv6 or outbound network access.')];
        }

        return [Translator::t('Check Host and Port, and whether outgoing connections are allowed from this server.')];
    }

    /**
     * Explain an authentication failure from the SMTP reply.
     *
     * @param string[] $lines
     *
     * @return string[]
     */
    public static function authFailure(int $code, array $lines, string $host): array
    {
        $text = strtolower(implode(' ', $lines));
        $hints = [];
        if (530 === $code && false !== strpos($text, 'starttls')) {
            $hints[] = Translator::t('The server wants encryption before login. Set SMTPSecure = PHPMailer::ENCRYPTION_STARTTLS.');
        } elseif (534 === $code || false !== strpos($text, 'application-specific password')
            || false !== strpos($text, 'app password')) {
            $hints[] = Translator::t('The server wants an app-specific password or OAuth instead of the account password.');
        } elseif (false !== strpos($text, 'smtpclientauthentication') || false !== strpos($text, '5.7.139')) {
            $hints[] = Translator::t('SMTP AUTH is disabled for this Microsoft 365 mailbox or tenant.');
        } elseif (504 === $code) {
            $hints[] = Translator::t('The server does not support the chosen AuthType. Leave AuthType empty to let PHPMailer pick one.');
        } elseif (535 === $code || 454 === $code) {
            $hints[] = Translator::t('Username or password rejected. Check for spaces or typos, and whether the account is allowed to use SMTP.');
        }

        return array_merge($hints, self::forProvider($host, 'auth'));
    }

    /**
     * Explain a rejected MAIL FROM or RCPT TO.
     *
     * @param string[] $lines
     *
     * @return string[]
     */
    public static function senderFailure(int $code, array $lines, string $host): array
    {
        $text = strtolower(implode(' ', $lines));
        $hints = [];
        if (530 === $code || false !== strpos($text, 'authentication required')) {
            $hints[] = Translator::t('The server only accepts mail after login. Set SMTPAuth = true with a username and password.');
        } elseif (false !== strpos($text, 'relay')) {
            $hints[] = Translator::t('The server will not relay for this sender or recipient: log in, or use an address on a domain the server handles.');
        } else {
            $hints[] = Translator::t('The server does not accept this address. Use an address on a domain your account is allowed to send for.');
        }

        return array_merge($hints, self::forProvider($host, 'sender'));
    }
}
