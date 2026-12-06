<?php

declare(strict_types=1);

namespace PHPMailerDiagnose\Tests;

use PHPMailerDiagnose\WebPage;
use PHPUnit\Framework\TestCase;

final class WebPageTest extends TestCase
{
    /** @var string */
    private $dir;

    /** @var string */
    private $self;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/phpmailer-diagnose-web-' . bin2hex(random_bytes(6));
        mkdir($this->dir);
        $this->self = $this->dir . '/phpmailer-diagnose.php';
        file_put_contents($this->self, 'the uploaded tool');
    }

    protected function tearDown(): void
    {
        foreach (glob($this->dir . '/*') ?: [] as $file) {
            unlink($file);
        }
        rmdir($this->dir);
    }

    /**
     * @param array<string, mixed> $post
     * @param array<string, mixed> $server
     *
     * @return array{status: int, headers: array<string, string>, body: string}
     */
    private function request(array $post = [], array $server = [], ?int $now = null): array
    {
        $server += ['REQUEST_METHOD' => $post ? 'POST' : 'GET', 'HTTPS' => 'on', 'HTTP_ACCEPT_LANGUAGE' => 'en'];

        return (new WebPage($this->self, $server, $post, $now))->handle();
    }

    private function code(): string
    {
        return (string) require $this->dir . '/' . WebPage::KEY_FILE;
    }

    public function testFirstVisitCreatesTheCodeWithoutShowingIt(): void
    {
        $response = $this->request();

        self::assertSame(200, $response['status']);
        self::assertFileExists($this->dir . '/' . WebPage::KEY_FILE);
        self::assertMatchesRegularExpression('/^[0-9a-f]{24}$/', $this->code());
        self::assertStringNotContainsString($this->code(), $response['body']);
        self::assertStringContainsString(WebPage::KEY_FILE, $response['body']);
        self::assertSame('no-store', $response['headers']['Cache-Control']);
        self::assertStringContainsString("default-src 'none'", $response['headers']['Content-Security-Policy']);
    }

    public function testWrongCodeIsRefusedAndNothingRuns(): void
    {
        $this->request();
        $response = $this->request(['code' => 'not-the-code-at-all', 'host' => '127.0.0.1', 'port' => '1']);

        self::assertSame(403, $response['status']);
        self::assertStringContainsString('Wrong access code.', $response['body']);
        self::assertStringNotContainsString('class="report"', $response['body']);
    }

    public function testDeleteNeedsTheCode(): void
    {
        $this->request();
        $this->request(['code' => 'not-the-code-at-all', 'action' => 'delete']);

        self::assertFileExists($this->self);
    }

    public function testRightCodeRunsTheDiagnosis(): void
    {
        $this->request();
        //Nothing listens on port 1, so the report ends at the connection
        $response = $this->request([
            'code' => $this->code(), 'host' => '127.0.0.1', 'port' => '1', 'secure' => '',
            'user' => 'me', 'password' => 'p4ss<w0rd>', 'lang' => 'nl',
        ]);

        self::assertSame(200, $response['status']);
        self::assertStringContainsString('class="report"', $response['body']);
        self::assertStringContainsString('Eerste probleem', $response['body']);
        self::assertStringNotContainsString('p4ss', $response['body'], 'The password must not come back in the page');
        self::assertStringNotContainsString($this->code(), $response['body']);
    }

    public function testOutputIsEscaped(): void
    {
        $this->request();
        $response = $this->request(['code' => $this->code(), 'host' => '"><script>alert(1)</script>', 'secure' => '']);

        self::assertStringNotContainsString('<script>', $response['body']);
    }

    public function testCopySwitchesItselfOffAfterADay(): void
    {
        $this->request();
        $code = $this->code();
        $response = $this->request(['code' => $code, 'host' => '127.0.0.1', 'port' => '1'], [], time() + WebPage::LIFETIME + 60);

        self::assertStringContainsString('more than 24 hours old', $response['body']);
        self::assertStringNotContainsString('class="report"', $response['body']);
        self::assertStringNotContainsString('<form', $response['body']);
    }

    public function testHandWrittenCodeMustBeLongEnough(): void
    {
        file_put_contents($this->dir . '/' . WebPage::KEY_FILE, "<?php return 'short';\n");
        $response = $this->request(['code' => 'short', 'host' => '127.0.0.1', 'port' => '1']);

        self::assertStringNotContainsString('class="report"', $response['body']);
        self::assertStringNotContainsString('<form', $response['body']);
    }

    public function testDeleteRemovesTheToolAndTheCode(): void
    {
        $this->request();
        $response = $this->request(['code' => $this->code(), 'action' => 'delete']);

        self::assertStringContainsString('have been deleted', $response['body']);
        self::assertFileDoesNotExist($this->self);
        self::assertFileDoesNotExist($this->dir . '/' . WebPage::KEY_FILE);
    }

    public function testWarnsWithoutHttps(): void
    {
        $response = $this->request([], ['HTTPS' => 'off']);

        self::assertStringContainsString('not using HTTPS', $response['body']);
    }
}
