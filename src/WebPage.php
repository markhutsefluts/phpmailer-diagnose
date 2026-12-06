<?php

declare(strict_types=1);

namespace PHPMailerDiagnose;

/**
 * The diagnosis as a web page, for hosting without a command line.
 *
 * The page is on the public internet while it is on a server, so it only works for someone who can
 * read a file on that server: the access code is in a file next to the page. It switches itself off
 * after a day and can delete itself.
 */
final class WebPage
{
    public const KEY_FILE = 'phpmailer-diagnose-key.php';
    public const LIFETIME = 86400;
    private const MIN_CODE_LENGTH = 16;

    /** @var string Path of the file that was uploaded: the PHAR, or the script when run from source */
    private $self;

    /** @var array<string, mixed> */
    private $server;

    /** @var array<string, mixed> */
    private $post;

    /** @var int */
    private $now;

    /**
     * @param array<string, mixed> $server $_SERVER
     * @param array<string, mixed> $post   $_POST
     */
    public function __construct(string $self, array $server, array $post, ?int $now = null)
    {
        $this->self = $self;
        $this->server = $server;
        $this->post = $post;
        $this->now = $now ?? time();
    }

    /**
     * @return array{status: int, headers: array<string, string>, body: string}
     */
    public function handle(): array
    {
        Translator::setLanguage($this->language());
        $status = 200;
        $notice = '';
        $report = null;
        $form = true;

        $created = $this->createKeyFile();
        $code = $this->storedCode();
        if (null === $code) {
            $notice = $this->box('warn', self::t(
                'This page could not create {file}. Create that file yourself, next to this page, with this content, and choose your own code of at least 16 characters:',
                ['file' => self::KEY_FILE]
            ) . '<pre>' . self::e("<?php return 'your-own-long-code';") . '</pre>');
            $form = false;
        } elseif ($this->expired()) {
            $notice = $this->box('warn', self::e(self::t(
                'This copy is more than 24 hours old and has switched itself off. Delete {file} to use it again, or delete the tool.',
                ['file' => self::KEY_FILE]
            )));
            $form = false;
        } elseif ('POST' === ($this->server['REQUEST_METHOD'] ?? 'GET')) {
            if (!hash_equals($code, $this->field('code'))) {
                //Slow down guessing
                usleep(1000000);
                $status = 403;
                $notice = $this->box('fail', self::e(self::t('Wrong access code.')));
            } elseif ('delete' === $this->field('action')) {
                return $this->response(200, $this->page($this->delete(), false, null));
            } else {
                $report = $this->diagnose();
            }
        } elseif ($created) {
            $notice = $this->box('info', self::e(self::t(
                'The code is in the file {file} next to this page. Open that file with FTP or your host\'s file manager.',
                ['file' => self::KEY_FILE]
            )));
        }

        return $this->response($status, $this->page($notice, $form, $report));
    }

    private function diagnose(): Report
    {
        $settings = new Settings();
        $settings->host = $this->field('host');
        $secure = $this->field('secure');
        $settings->secure = in_array($secure, [Settings::SECURE_NONE, Settings::SECURE_STARTTLS, Settings::SECURE_SMTPS], true)
            ? $secure
            : Settings::SECURE_STARTTLS;
        $port = (int) $this->field('port');
        $settings->port = $port > 0 && $port < 65536 ? $port : (Settings::SECURE_SMTPS === $settings->secure ? 465 : 587);
        $settings->username = $this->field('user');
        $settings->password = $this->field('password', false);
        $settings->from = $this->field('from');
        $settings->to = $this->field('to');
        //Stay well inside the web server's own time limit
        $settings->timeout = 10;
        if (function_exists('set_time_limit')) {
            @set_time_limit(120);
        }

        return (new Diagnoser($settings))
            ->inLanguage($this->language())
            ->withTestMessage('1' === $this->field('send'))
            ->run();
    }

    /**
     * Create the file with the access code on first use.
     *
     * @return bool Whether it was created now
     */
    private function createKeyFile(): bool
    {
        $file = $this->keyFile();
        if (file_exists($file)) {
            return false;
        }
        $code = bin2hex(random_bytes(12));
        //As PHP, so that asking the web server for this file shows nothing
        if (false === @file_put_contents($file, "<?php return '" . $code . "';\n", LOCK_EX)) {
            return false;
        }
        @chmod($file, 0600);

        return true;
    }

    private function storedCode(): ?string
    {
        $file = $this->keyFile();
        if (!is_file($file) || !is_readable($file)) {
            return null;
        }
        //Read, not include: the file may have been written by hand
        if (!preg_match('/return\s*([\'"])([^\'"\\\\]+)\1\s*;/', (string) file_get_contents($file), $match)) {
            return null;
        }

        return strlen($match[2]) >= self::MIN_CODE_LENGTH ? $match[2] : null;
    }

    private function expired(): bool
    {
        $created = @filemtime($this->keyFile());

        return false === $created || $this->now - $created > self::LIFETIME;
    }

    private function delete(): string
    {
        $failed = [];
        foreach ([$this->keyFile(), $this->self] as $file) {
            if (file_exists($file) && !@unlink($file)) {
                $failed[] = basename($file);
            }
        }
        if ($failed) {
            return $this->box('fail', self::e(self::t(
                'Could not delete {file}. Delete it yourself with FTP or your host\'s file manager.',
                ['file' => implode(', ', $failed)]
            )));
        }

        return $this->box('ok', self::e(self::t('The tool and its access code have been deleted from the server.')));
    }

    private function keyFile(): string
    {
        return dirname($this->self) . '/' . self::KEY_FILE;
    }

    private function language(): string
    {
        $language = $this->field('lang');
        if ('' === $language && isset($this->server['QUERY_STRING'])) {
            parse_str((string) $this->server['QUERY_STRING'], $query);
            $language = is_string($query['lang'] ?? null) ? $query['lang'] : '';
        }

        return '' !== $language ? $language : (string) ($this->server['HTTP_ACCEPT_LANGUAGE'] ?? 'en');
    }

    private function field(string $name, bool $trim = true): string
    {
        $value = $this->post[$name] ?? '';
        if (!is_string($value)) {
            return '';
        }

        return $trim ? trim($value) : $value;
    }

    private function isHttps(): bool
    {
        return 'on' === strtolower((string) ($this->server['HTTPS'] ?? ''))
            || 'https' === strtolower((string) ($this->server['HTTP_X_FORWARDED_PROTO'] ?? ''));
    }

    /**
     * @return array{status: int, headers: array<string, string>, body: string}
     */
    private function response(int $status, string $body): array
    {
        return [
            'status' => $status,
            'headers' => [
                'Content-Type' => 'text/html; charset=utf-8',
                'Cache-Control' => 'no-store',
                'X-Robots-Tag' => 'noindex, nofollow',
                'X-Content-Type-Options' => 'nosniff',
                'Referrer-Policy' => 'no-referrer',
                'Content-Security-Policy' => "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                    . "frame-ancestors 'none'; base-uri 'none'",
            ],
            'body' => $body,
        ];
    }

    private function page(string $notice, bool $form, ?Report $report): string
    {
        $title = self::e(self::t('SMTP diagnostics for PHPMailer'));
        $html = '<!doctype html><html lang="' . self::e(Translator::language()) . '"><head><meta charset="utf-8">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex">'
            . '<title>' . $title . '</title><style>' . self::CSS . '</style></head><body><main><h1>' . $title . '</h1>';
        $html .= $notice;
        if ($form && !$this->isHttps()) {
            $html .= $this->box('warn', self::e(self::t(
                'This page is not using HTTPS: the password you enter here travels unencrypted.'
            )));
        }
        if (null !== $report) {
            $html .= $this->report($report);
        }
        if ($form) {
            $html .= $this->form();
        }

        return $html . '</main></body></html>';
    }

    private function report(Report $report): string
    {
        $symbols = [Check::OK => '✔', Check::INFO => 'ℹ', Check::WARN => '⚠', Check::FAIL => '✘', Check::SKIP => '–'];
        $html = '<section class="report"><table>';
        foreach ($report->checks() as $check) {
            $html .= '<tr class="' . self::e($check->status) . '"><td class="symbol">' . ($symbols[$check->status] ?? '')
                . '</td><th scope="row">' . self::e($check->label) . '</th><td>' . self::e($check->message);
            foreach ($check->hints as $hint) {
                $html .= '<div class="hint">→ ' . self::e($hint) . '</div>';
            }
            $html .= '</td></tr>';
        }
        $html .= '</table>';
        $failure = $report->firstFailure();
        $html .= null === $failure
            ? $this->box('ok', self::e(self::t('No problems found.')))
            : $this->box('fail', self::e(self::t(
                'First problem: {step}. Fix that first; later steps depend on it.',
                ['step' => $failure->label]
            )));
        if ($report->transcript()) {
            $html .= '<details><summary>' . self::e(self::t('SMTP transcript (credentials masked):')) . '</summary><pre>'
                . self::e(implode("\n", $report->transcript())) . '</pre></details>';
        }

        return $html . '</section>';
    }

    private function form(): string
    {
        $secure = array_key_exists('secure', $this->post) ? $this->field('secure') : Settings::SECURE_STARTTLS;
        $options = '';
        foreach (
            [
                Settings::SECURE_STARTTLS => self::t('STARTTLS (port 587)'),
                Settings::SECURE_SMTPS => self::t('SMTPS (port 465)'),
                Settings::SECURE_NONE => self::t('None'),
            ] as $value => $label
        ) {
            $options .= '<option value="' . self::e($value) . '"' . ($value === $secure ? ' selected' : '') . '>'
                . self::e($label) . '</option>';
        }
        $languages = '';
        foreach (Translator::languages() as $code) {
            $languages .= '<option value="' . self::e($code) . '"' . ($code === Translator::language() ? ' selected' : '')
                . '>' . self::e($code) . '</option>';
        }
        $input = function (string $name, string $label, string $type = 'text', string $extra = ''): string {
            //A password is never put back into the page
            $value = 'password' === $type ? '' : $this->field($name);

            return '<label>' . self::e($label) . '<input name="' . $name . '" type="' . $type . '" value="'
                . self::e($value) . '" autocapitalize="none" spellcheck="false" ' . $extra . '></label>';
        };

        return '<form method="post" autocomplete="off">'
            . $input('code', self::t('Access code'), 'password', 'required autocomplete="off"')
            . '<p class="help">' . self::e(self::t(
                'The code is in the file {file} next to this page. Open that file with FTP or your host\'s file manager.',
                ['file' => self::KEY_FILE]
            )) . '</p>'
            . $input('host', self::t('SMTP server'), 'text', 'required placeholder="smtp.example.com"')
            . '<div class="row"><label>' . self::e(self::t('Encryption')) . '<select name="secure">' . $options . '</select></label>'
            . $input('port', self::t('Port'), 'number', 'min="1" max="65535" placeholder="587"') . '</div>'
            . $input('user', self::t('User name'), 'text', 'autocomplete="off"')
            . $input('password', self::t('Password'), 'password', 'autocomplete="new-password"')
            . '<p class="help">' . self::e(self::t('The password is used for this test only and is not stored.')) . '</p>'
            . $input('from', self::t('Sender address'), 'email')
            . $input('to', self::t('Recipient address'), 'email')
            . '<label class="check"><input type="checkbox" name="send" value="1"' . ('1' === $this->field('send') ? ' checked' : '')
            . '> ' . self::e(self::t('Also send a short test message')) . '</label>'
            . '<label>' . self::e(self::t('Language')) . '<select name="lang">' . $languages . '</select></label>'
            . '<button type="submit" name="action" value="run">' . self::e(self::t('Run the diagnosis')) . '</button>'
            . $this->box('warn', self::e(self::t(
                'Delete this tool from the server when you are done. Anyone who has the access code can use it to test mail servers.'
            )))
            . '<button type="submit" name="action" value="delete" class="danger" formnovalidate>'
            . self::e(self::t('Delete this tool now')) . '</button></form>';
    }

    private function box(string $kind, string $html): string
    {
        return '<div class="box ' . $kind . '">' . $html . '</div>';
    }

    private static function e(string $text): string
    {
        return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    /**
     * @param array<string, string|int> $vars
     */
    private static function t(string $message, array $vars = []): string
    {
        return Translator::t($message, $vars);
    }

    private const CSS = <<<'CSS'
:root{color-scheme:light dark;--bg:#fff;--fg:#1a1a1a;--muted:#5f6368;--line:#d0d4d9;--ok:#1a7f37;--warn:#9a6700;--fail:#cf222e;--info:#0969da;--soft:#f4f5f7}
@media(prefers-color-scheme:dark){:root{--bg:#16181c;--fg:#e8e8e8;--muted:#9aa0a6;--line:#3a3f45;--ok:#3fb950;--warn:#d29922;--fail:#ff7b72;--info:#58a6ff;--soft:#22262b}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,sans-serif}
main{max-width:44rem;margin:0 auto;padding:1rem}h1{font-size:1.35rem;margin:.5rem 0 1rem}
label{display:block;margin:.9rem 0 0;font-weight:600}input,select{display:block;width:100%;min-height:44px;margin-top:.25rem;padding:.5rem .6rem;font:inherit;color:inherit;background:var(--bg);border:1px solid var(--line);border-radius:6px}
.check{display:flex;align-items:center;gap:.6rem;min-height:44px;font-weight:400}.check input{width:1.3rem;min-height:1.3rem;margin:0}
.row{display:grid;grid-template-columns:2fr 1fr;gap:.8rem}.help{margin:.3rem 0 0;color:var(--muted);font-size:.9rem}
button{display:block;width:100%;min-height:48px;margin:1.2rem 0 0;font:inherit;font-weight:600;color:#fff;background:var(--info);border:0;border-radius:6px;cursor:pointer}
button.danger{background:transparent;color:var(--fail);border:1px solid var(--fail);margin-top:.6rem}
.box{margin:1rem 0;padding:.7rem .9rem;border-left:4px solid var(--line);background:var(--soft);border-radius:4px;overflow-wrap:anywhere}
.box.ok{border-color:var(--ok)}.box.warn{border-color:var(--warn)}.box.fail{border-color:var(--fail)}.box.info{border-color:var(--info)}
table{width:100%;border-collapse:collapse}td,th{padding:.45rem .4rem;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{white-space:nowrap;font-weight:600}.symbol{width:1.6rem;font-weight:700}tr.ok .symbol{color:var(--ok)}tr.warn .symbol{color:var(--warn)}tr.fail .symbol{color:var(--fail)}tr.info .symbol{color:var(--info)}tr.skip{color:var(--muted)}
.hint{color:var(--muted);margin-top:.2rem}pre{overflow-x:auto;padding:.6rem;background:var(--soft);border-radius:4px;font-size:.85rem}details{margin:1rem 0}summary{cursor:pointer;min-height:44px;display:flex;align-items:center}
@media(max-width:30rem){.row{grid-template-columns:1fr}th{white-space:normal}}
CSS;
}
