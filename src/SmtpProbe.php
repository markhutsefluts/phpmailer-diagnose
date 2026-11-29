<?php

declare(strict_types=1);

namespace PHPMailerDiagnose;

/**
 * A minimal SMTP client that keeps every detail a diagnosis needs:
 * PHP warnings, timings, the TLS certificate and the full conversation.
 */
final class SmtpProbe
{
    /** @var resource|null */
    private $stream;

    /** @var string[] */
    private $transcript = [];

    /** @var string[] PHP warnings raised by the last network operation */
    public $warnings = [];

    /** @var int */
    public $errno = 0;

    /** @var string */
    public $errstr = '';

    /** @var float Seconds taken by the last connect() */
    public $connectTime = 0.0;

    /** @var int */
    private $timeout;

    public function __construct(int $timeout = 15)
    {
        $this->timeout = $timeout;
    }

    /**
     * Open a TCP connection, or a TLS connection for $implicitTls (SMTPS, usually port 465).
     *
     * @param array $sslOptions Extra 'ssl' stream context options
     */
    public function connect(string $host, int $port, bool $implicitTls, array $sslOptions = []): bool
    {
        $this->close();
        $ssl = array_merge([
            'verify_peer' => true,
            'verify_peer_name' => true,
            'peer_name' => $host,
            'SNI_enabled' => true,
            'capture_peer_cert' => true,
        ], $sslOptions);
        $context = stream_context_create(['ssl' => $ssl]);
        $target = ($implicitTls ? 'ssl://' : 'tcp://') . $this->formatHost($host) . ':' . $port;
        $start = microtime(true);
        $stream = $this->withWarnings(function () use ($target, $context) {
            $errno = 0;
            $errstr = '';
            $stream = stream_socket_client($target, $errno, $errstr, $this->timeout, STREAM_CLIENT_CONNECT, $context);
            $this->errno = (int) $errno;
            $this->errstr = (string) $errstr;

            return $stream;
        });
        $this->connectTime = microtime(true) - $start;
        if (!is_resource($stream)) {
            return false;
        }
        stream_set_timeout($stream, $this->timeout);
        $this->stream = $stream;

        return true;
    }

    /**
     * Read one (possibly multi-line) SMTP reply.
     *
     * @return array{0:int,1:string[]} Reply code (0 on timeout or closed connection) and text lines
     */
    public function read(): array
    {
        $lines = [];
        $code = 0;
        while (is_resource($this->stream)) {
            $line = fgets($this->stream, 4096);
            if (false === $line) {
                break;
            }
            $line = rtrim($line, "\r\n");
            $this->transcript[] = 'S: ' . $line;
            $code = (int) substr($line, 0, 3);
            $lines[] = (string) substr($line, 4);
            if (strlen($line) < 4 || ' ' === $line[3]) {
                break;
            }
        }

        return [$code, $lines];
    }

    /**
     * Send a command and read the reply.
     *
     * @return array{0:int,1:string[]}
     */
    public function command(string $command, ?string $logAs = null): array
    {
        if (!is_resource($this->stream)) {
            return [0, []];
        }
        $this->transcript[] = 'C: ' . ($logAs ?? $command);
        fwrite($this->stream, $command . "\r\n");

        return $this->read();
    }

    public function startTls(): bool
    {
        if (!is_resource($this->stream)) {
            return false;
        }
        $method = STREAM_CRYPTO_METHOD_TLS_CLIENT;
        if (defined('STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT')) {
            $method |= STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT;
        }
        if (defined('STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT')) {
            $method |= STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT;
        }
        $stream = $this->stream;

        return true === $this->withWarnings(function () use ($stream, $method) {
            return stream_socket_enable_crypto($stream, true, $method);
        });
    }

    /**
     * The peer certificate, parsed, if TLS is active and the certificate was captured.
     */
    public function certificate(): ?array
    {
        if (!is_resource($this->stream)) {
            return null;
        }
        $params = stream_context_get_params($this->stream);
        $cert = $params['options']['ssl']['peer_certificate'] ?? null;
        if (!$cert) {
            return null;
        }
        $parsed = openssl_x509_parse($cert);

        return is_array($parsed) ? $parsed : null;
    }

    /**
     * TLS protocol and cipher of the active connection.
     *
     * @return array{protocol?:string,cipher_name?:string}
     */
    public function crypto(): array
    {
        if (!is_resource($this->stream)) {
            return [];
        }
        $meta = stream_get_meta_data($this->stream);

        return (array) ($meta['crypto'] ?? []);
    }

    public function close(): void
    {
        if (is_resource($this->stream)) {
            fclose($this->stream);
        }
        $this->stream = null;
    }

    /**
     * @return string[]
     */
    public function transcript(): array
    {
        return $this->transcript;
    }

    /**
     * Everything PHP said about the last failure, as one line.
     */
    public function errorText(): string
    {
        $parts = array_merge($this->warnings, [$this->errstr]);
        $parts = array_map(static function ($text) {
            $text = (string) preg_replace('/^stream_socket_(client|enable_crypto)\(\): /', '', (string) $text);

            return trim((string) preg_replace('/\s+/', ' ', $text));
        }, $parts);

        return implode(' / ', array_values(array_unique(array_filter($parts))));
    }

    /**
     * @return mixed
     */
    private function withWarnings(callable $operation)
    {
        $this->warnings = [];
        set_error_handler(function ($errno, $errstr) {
            $this->warnings[] = (string) $errstr;

            return true;
        });
        try {
            return $operation();
        } finally {
            restore_error_handler();
        }
    }

    private function formatHost(string $host): string
    {
        if (false !== filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            return '[' . $host . ']';
        }

        return $host;
    }

    public function __destruct()
    {
        $this->close();
    }
}
