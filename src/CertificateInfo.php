<?php

declare(strict_types=1);

namespace PHPMailerDiagnose;

/**
 * Helpers for reading a parsed X.509 certificate (openssl_x509_parse()).
 */
final class CertificateInfo
{
    /**
     * The DNS names the certificate is valid for.
     *
     * @return string[]
     */
    public static function names(array $cert): array
    {
        $names = [];
        $san = (string) ($cert['extensions']['subjectAltName'] ?? '');
        foreach (explode(',', $san) as $entry) {
            $entry = trim($entry);
            if (0 === stripos($entry, 'DNS:')) {
                $names[] = strtolower(substr($entry, 4));
            } elseif (0 === stripos($entry, 'IP Address:')) {
                $names[] = trim(substr($entry, 11));
            }
        }
        if (!$names && isset($cert['subject']['CN'])) {
            $names = (array) $cert['subject']['CN'];
        }

        return array_values(array_unique($names));
    }

    public static function matchesHost(array $cert, string $host): bool
    {
        $host = strtolower(rtrim($host, '.'));
        foreach (self::names($cert) as $name) {
            if ($name === $host) {
                return true;
            }
            //A wildcard covers exactly one label: *.example.com matches smtp.example.com only
            if (0 === strpos($name, '*.')) {
                $suffix = substr($name, 1);
                $dot = strpos($host, '.');
                if (false !== $dot && substr($host, $dot) === $suffix) {
                    return true;
                }
            }
        }

        return false;
    }

    public static function issuerName(array $cert): string
    {
        $issuer = (array) ($cert['issuer'] ?? []);
        $name = $issuer['O'] ?? $issuer['CN'] ?? Translator::t('unknown issuer');

        return is_array($name) ? (string) reset($name) : (string) $name;
    }

    public static function isSelfSigned(array $cert): bool
    {
        return isset($cert['issuer'], $cert['subject']) && $cert['issuer'] == $cert['subject'];
    }

    /**
     * Explain, in order of likelihood, why a certificate failed verification.
     *
     * @return string[]
     */
    public static function explainFailure(array $cert, string $host, ?int $now = null): array
    {
        $now = $now ?? time();
        $names = self::names($cert);
        $shown = implode(', ', array_slice($names, 0, 5)) . (count($names) > 5 ? ', …' : '');
        $from = (int) ($cert['validFrom_time_t'] ?? 0);
        $to = (int) ($cert['validTo_time_t'] ?? 0);
        if ($to && $to < $now) {
            return [
                Translator::t('The server\'s certificate expired on {date}.', ['date' => gmdate('Y-m-d', $to)]),
                Translator::t('Only the mail provider can fix this by renewing it. Until then, use another host name or port they offer.'),
            ];
        }
        if ($from && $from > $now) {
            return [
                Translator::t('The certificate is not valid until {date}. Check that this server\'s clock is correct.', ['date' => gmdate('Y-m-d', $from)]),
            ];
        }
        if (!self::matchesHost($cert, $host)) {
            return [
                Translator::t('The certificate is for {names}, not for {host}.', ['names' => $shown, 'host' => $host]),
                Translator::t('Use one of the names in the certificate as Host. On shared hosting this is often the server name (e.g. server123.hosting.com) instead of mail.yourdomain.com.'),
            ];
        }
        if (self::isSelfSigned($cert)) {
            return [
                Translator::t('The certificate is self-signed, so it cannot be verified.'),
                Translator::t('Ask the provider for a properly signed certificate. For a server you control, add its certificate to SMTPOptions[\'ssl\'][\'cafile\'] instead of turning verification off.'),
            ];
        }

        return [
            Translator::t('The certificate (issued by {issuer}) could not be verified against the CA certificates on this machine.', ['issuer' => self::issuerName($cert)]),
            Translator::t('The CA bundle is probably outdated or missing the intermediate certificate. Update the ca-certificates package, or set openssl.cafile in php.ini to a current cacert.pem (https://curl.se/docs/caextract.html).'),
        ];
    }
}
