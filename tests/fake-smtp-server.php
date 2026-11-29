<?php

/**
 * A tiny scripted SMTP server for the tests. Prints its port on the first line of output.
 * Usage: php fake-smtp-server.php [mode] [certfile]
 *   mode "plain":     no STARTTLS, AUTH PLAIN LOGIN
 *   mode "starttls":  STARTTLS with the given certificate, AUTH only after TLS
 *   mode "silent":    accepts connections but never greets
 *   mode "refuse":    greets with 554
 * Accepts user "user" with password "secret", and senders/recipients @example.com.
 */

$mode = $argv[1] ?? 'plain';
$certfile = $argv[2] ?? '';
$context = stream_context_create(['ssl' => ['local_cert' => $certfile, 'verify_peer' => false]]);
$server = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $context);
if (!$server) {
    fwrite(STDERR, "$errstr\n");
    exit(1);
}
$name = stream_socket_get_name($server, false);
echo substr($name, strrpos($name, ':') + 1), "\n";
flush();

while ($client = @stream_socket_accept($server, 30)) {
    stream_set_timeout($client, 10);
    if ('silent' === $mode) {
        sleep(3);
        fclose($client);
        continue;
    }
    if ('refuse' === $mode) {
        fwrite($client, "554 5.7.1 Your IP is on a blocklist\r\n");
        fclose($client);
        continue;
    }
    $tls = false;
    $authed = false;
    fwrite($client, "220 fake.test ESMTP ready\r\n");
    while (false !== ($line = fgets($client))) {
        $line = rtrim($line, "\r\n");
        $verb = strtoupper((string) strtok($line, ' '));
        if ('EHLO' === $verb) {
            $ext = ['fake.test'];
            if ('starttls' === $mode && !$tls) {
                $ext[] = 'STARTTLS';
            }
            if ('plain' === $mode || $tls) {
                $ext[] = 'AUTH PLAIN LOGIN';
            }
            $ext[] = 'SIZE 1000000';
            $last = array_pop($ext);
            foreach ($ext as $e) {
                fwrite($client, "250-$e\r\n");
            }
            fwrite($client, "250 $last\r\n");
        } elseif ('STARTTLS' === $verb) {
            fwrite($client, "220 Go ahead\r\n");
            $tls = (bool) @stream_socket_enable_crypto($client, true, STREAM_CRYPTO_METHOD_TLS_SERVER);
            if (!$tls) {
                break;
            }
        } elseif ('AUTH' === $verb) {
            $parts = explode(' ', $line);
            $ok = false;
            if ('PLAIN' === strtoupper($parts[1] ?? '')) {
                $ok = "\0user\0secret" === base64_decode($parts[2] ?? '');
            } else {
                fwrite($client, "334 VXNlcm5hbWU6\r\n");
                $user = base64_decode(rtrim((string) fgets($client)));
                fwrite($client, "334 UGFzc3dvcmQ6\r\n");
                $pass = base64_decode(rtrim((string) fgets($client)));
                $ok = 'user' === $user && 'secret' === $pass;
            }
            $authed = $ok;
            fwrite($client, $ok ? "235 2.7.0 Authentication successful\r\n" : "535 5.7.8 Authentication credentials invalid\r\n");
        } elseif ('MAIL' === $verb) {
            if (!$authed) {
                fwrite($client, "530 5.7.0 Authentication required\r\n");
            } else {
                fwrite($client, preg_match('/@example\.com>$/i', $line) ? "250 OK\r\n" : "550 5.7.1 Sender not allowed\r\n");
            }
        } elseif ('RCPT' === $verb) {
            fwrite($client, preg_match('/@example\.com>$/i', $line) ? "250 OK\r\n" : "550 5.1.1 No such user\r\n");
        } elseif ('RSET' === $verb || 'NOOP' === $verb) {
            fwrite($client, "250 OK\r\n");
        } elseif ('QUIT' === $verb) {
            fwrite($client, "221 Bye\r\n");
            break;
        } else {
            fwrite($client, "502 Command not implemented\r\n");
        }
    }
    fclose($client);
}
