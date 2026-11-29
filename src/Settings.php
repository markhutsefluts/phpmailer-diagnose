<?php

declare(strict_types=1);

namespace PHPMailerDiagnose;

use PHPMailer\PHPMailer\PHPMailer;

/**
 * The SMTP settings to diagnose.
 */
final class Settings
{
    public const SECURE_NONE = '';
    public const SECURE_STARTTLS = 'tls';
    public const SECURE_SMTPS = 'ssl';

    /** @var string */
    public $host = '';
    /** @var int */
    public $port = 587;
    /** @var string One of the SECURE_* constants */
    public $secure = self::SECURE_STARTTLS;
    /** @var bool Use STARTTLS when offered, even if $secure is empty (PHPMailer::$SMTPAutoTLS) */
    public $autoTls = true;
    /** @var string */
    public $username = '';
    /** @var string */
    public $password = '';
    /** @var string Empty for automatic, or e.g. LOGIN, PLAIN, CRAM-MD5, XOAUTH2 */
    public $authType = '';
    /** @var string Envelope sender to test with MAIL FROM */
    public $from = '';
    /** @var string Recipient to test with RCPT TO */
    public $to = '';
    /** @var int */
    public $timeout = 15;
    /** @var string Name to send in EHLO */
    public $helo = '';
    /** @var array Stream context options, as in PHPMailer::$SMTPOptions */
    public $options = [];

    /**
     * Take the settings from an already configured PHPMailer instance.
     * Only the first host of a multi-host Host setting is used.
     */
    public static function fromMailer(PHPMailer $mail): self
    {
        $settings = new self();
        $hosts = preg_split('/[;,]/', (string) $mail->Host) ?: [''];
        $host = trim((string) $hosts[0]);
        $settings->port = (int) $mail->Port;
        $settings->secure = (string) $mail->SMTPSecure;
        if (preg_match('/^(ssl|tls):\/\/(.*)$/i', $host, $m)) {
            $settings->secure = strtolower($m[1]);
            $host = $m[2];
        }
        if (preg_match('/^(.+):(\d+)$/', $host, $m) && false === strpos($m[1], ':')) {
            $host = $m[1];
            $settings->port = (int) $m[2];
        }
        $settings->host = $host;
        $settings->autoTls = (bool) $mail->SMTPAutoTLS;
        $settings->username = (string) $mail->Username;
        $settings->password = (string) $mail->Password;
        $settings->authType = (string) $mail->AuthType;
        $settings->from = (string) ($mail->Sender ?: $mail->From);
        $to = $mail->getToAddresses();
        if ($to) {
            $settings->to = (string) $to[0][0];
        }
        $settings->timeout = (int) $mail->Timeout ?: 15;
        $settings->helo = (string) $mail->Helo;
        $settings->options = (array) $mail->SMTPOptions;

        return $settings;
    }

    public function usesImplicitTls(): bool
    {
        return self::SECURE_SMTPS === $this->secure;
    }

    public function hostIsIp(): bool
    {
        return false !== filter_var(trim($this->host, '[]'), FILTER_VALIDATE_IP);
    }
}
