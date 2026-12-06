# phpmailer-diagnose

Step-by-step SMTP diagnostics for [PHPMailer](https://github.com/PHPMailer/PHPMailer).

"SMTP connect() failed" is the most common PHPMailer support question, and the
answer is almost never in PHPMailer itself: a blocked port, the wrong encryption
mode, an outdated CA bundle, a certificate for a different host name, an app
password that Gmail wants, SMTP AUTH switched off in Microsoft 365…

This tool walks through the connection the way PHPMailer makes it, stops at the
first step that fails, and tells you in plain language what is wrong and what to
change.

```
$ phpmailer-diagnose --host=mail.example.com --user=me@example.com --from=me@example.com
ℹ Environment    PHP 8.3.6, PHPMailer 7.2.0, OpenSSL 3.0.13 30 Jan 2024
ℹ Configuration  mail.example.com:587, STARTTLS, login as me@example.com
✔ DNS            mail.example.com → 203.0.113.25
✔ Connection     Connected to port 587 in 14 ms.
✔ Greeting       220 mail.example.com ESMTP
✔ EHLO           Extensions: PIPELINING, SIZE, STARTTLS, ENHANCEDSTATUSCODES, 8BITMIME
✘ TLS            The TLS handshake failed: Peer certificate subjectAltName did not match expected name `mail.example.com'
                 → The certificate is for server42.hosting.net, not for mail.example.com.
                 → Use one of the names in the certificate as Host. On shared hosting this is often the
                   server name (e.g. server123.hosting.com) instead of mail.yourdomain.com.

First problem: TLS. Fix that first; later steps depend on it.
```

## What it checks

| Step | What can go wrong |
|---|---|
| Environment | Missing OpenSSL, unreadable CA bundle, `stream_socket_client` disabled |
| Configuration | Port 465 with STARTTLS, port 587 with SMTPS, port 25, verification switched off in `SMTPOptions` |
| DNS | Typos, a URL instead of a host name |
| Connection | Refused vs. timed out (blocked by the host), with the real PHP error |
| Greeting | No greeting (SMTPS port used without `ssl`), client IP blocked |
| EHLO / STARTTLS | STARTTLS required but not offered, or offered but not used |
| Certificate | Expired, not yet valid, wrong host name, self-signed, unknown CA, old TLS versions, expiry soon |
| Login | Wrong password, app password or OAuth needed, SMTP AUTH disabled, unsupported `AuthType` |
| Sender / recipient | `MAIL FROM` and `RCPT TO` refused (unverified sender, no relay), then `RSET`, so nothing is sent |
| Test message | Optional, with `--send` |

It knows the usual pitfalls of Gmail, Microsoft 365, Amazon SES, SendGrid,
Mailgun and SMTP2GO.

Passwords never appear in the output: the SMTP transcript masks them.

The report is available in English, Dutch, German, French and Spanish
(`--lang=nl`, or `->inLanguage('nl')` from PHP). Without `--lang`, the command
line follows your `LANG` setting.

## Install

### As one file

Download `phpmailer-diagnose.phar` from the [latest release](https://github.com/markhutsefluts/phpmailer-diagnose/releases/latest) and run it with PHP. It contains the tool and PHPMailer, so you need neither Composer nor a project. That makes it the easiest choice on shared hosting.

```
curl -LO https://github.com/markhutsefluts/phpmailer-diagnose/releases/latest/download/phpmailer-diagnose.phar
php phpmailer-diagnose.phar --host=mail.example.com --user=me@example.com --from=me@example.com
```

Requires PHP 7.4 or newer with OpenSSL. The release also has a `.sha256` file to check the download against. The file tests with its own copy of PHPMailer; to test with the version your project uses, install with Composer instead.

### As a web page, for hosting without a command line

Download `phpmailer-diagnose.php` from the [latest release](https://github.com/markhutsefluts/phpmailer-diagnose/releases/latest), upload it to your site and open it in your browser, e.g. `https://example.com/phpmailer-diagnose.php`. It runs the same checks from your web server, which is where your mail is sent from.

The page is on the public internet for as long as the file is on your server, so:

- It asks for an access code. On the first visit it writes the code to `phpmailer-diagnose-key.php` next to itself; read that file with FTP or your host's file manager. Asking the web server for that file shows nothing.
- It switches itself off 24 hours after the first visit.
- It has a button to delete itself and the code. **Use it when you are done.**
- The SMTP password you enter is used for that one test and is not stored. Use the page over HTTPS.

### With Composer

```
composer require --dev markhutsefluts/phpmailer-diagnose
vendor/bin/phpmailer-diagnose --host=mail.example.com --user=me@example.com --from=me@example.com
```

Requires PHP 7.4 or newer with OpenSSL, and PHPMailer 6.9 or 7.

### Building the file yourself

```
php -d phar.readonly=0 build/phar.php
```

## Command line

```
vendor/bin/phpmailer-diagnose --host=smtp.example.com [options]

  --port=PORT        Port (default 587, or 465 with --secure=ssl)
  --secure=MODE      tls (STARTTLS, default), ssl (SMTPS) or none
  --no-autotls       With --secure=none, do not use STARTTLS when offered
  --user=USERNAME    Log in; the password comes from SMTP_PASSWORD, or is asked for
  --auth=TYPE        LOGIN, PLAIN, CRAM-MD5 or XOAUTH2 (default: automatic)
  --from=ADDRESS     Test this sender with MAIL FROM
  --to=ADDRESS       Test this recipient with RCPT TO
  --send             Also send a short test message
  --helo=NAME        Name to send in EHLO
  --timeout=SECONDS  Network timeout (default 15)
  --transcript       Show the SMTP conversation
  --json             Output JSON
  --lang=CODE        en, nl, de, fr or es (default: from LANG, else en)
```

The exit code is 0 when no problems were found and 1 otherwise, so it also works
as a health check in a deployment script or cron job.

Run it on the server that sends the mail: a port that is open on your laptop may
be blocked on your hosting.

## From PHP

Pass the PHPMailer instance you already configured:

```php
use PHPMailerDiagnose\Diagnoser;

$mail = new PHPMailer\PHPMailer\PHPMailer(true);
$mail->isSMTP();
$mail->Host = 'smtp.example.com';
// ... your usual settings

$report = Diagnoser::forMailer($mail)->run();

if ($report->hasFailures()) {
    error_log($report->toText());
}
```

`$report->checks()` returns the individual results, and the report can be
`json_encode()`d.

## Troubleshooting

**"The certificate could not be fetched for a closer look."** When the TLS
handshake fails, the tool connects a second time, without verification, only to
read the certificate and tell you *why* it was rejected (expired, wrong host
name, self-signed, unknown CA). If that second connection also fails, for
example because of a network hiccup, you get a general explanation instead. Run
the check again, or look at the certificate yourself:

```
openssl s_client -connect smtp.example.com:465 -servername smtp.example.com
openssl s_client -connect smtp.example.com:587 -servername smtp.example.com -starttls smtp
```

**Results differ between your laptop and your server.** Always run the tool on
the server that sends the mail. Hosting providers often block outgoing SMTP
ports, and the server may have an older CA bundle or OpenSSL version than your
laptop.

**"No SMTP greeting received" on port 465.** Port 465 expects TLS from the first
byte. Use `--secure=ssl` (or `SMTPSecure = PHPMailer::ENCRYPTION_SMTPS`).

## Licence

MIT
