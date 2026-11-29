<?php

declare(strict_types=1);

namespace PHPMailerDiagnose\Tests;

use PHPMailerDiagnose\Diagnoser;
use PHPMailerDiagnose\Settings;
use PHPMailerDiagnose\Translator;
use PHPUnit\Framework\TestCase;

final class TranslatorTest extends TestCase
{
    protected function tearDown(): void
    {
        Translator::setLanguage('en');
    }

    public function testLanguageSelection(): void
    {
        self::assertSame(['de', 'en', 'es', 'fr', 'nl'], self::sorted(Translator::languages()));
        Translator::setLanguage('nl_NL.UTF-8');
        self::assertSame('nl', Translator::language());
        Translator::setLanguage('xx');
        self::assertSame('en', Translator::language());
    }

    public function testPlaceholders(): void
    {
        Translator::setLanguage('nl');
        self::assertSame('TCP-poort 587 is open.', Translator::t('TCP port {port} is open.', ['port' => 587]));
        Translator::setLanguage('de');
        self::assertSame('TCP-Port 587 ist offen.', Translator::t('TCP port {port} is open.', ['port' => 587]));
    }

    public function testUnknownMessageFallsBackToEnglish(): void
    {
        Translator::setLanguage('fr');
        self::assertSame('Something new 1', Translator::t('Something new {n}', ['n' => 1]));
    }

    /**
     * Every catalogue must translate every English message, with the same placeholders.
     */
    public function testCataloguesAreComplete(): void
    {
        $catalogues = [];
        foreach (['nl', 'de', 'fr', 'es'] as $code) {
            $catalogues[$code] = require __DIR__ . '/../lang/' . $code . '.php';
        }
        $keys = array_keys($catalogues['nl']);
        foreach ($catalogues as $code => $catalogue) {
            self::assertSame($keys, array_keys($catalogue), "$code has different messages than nl");
            foreach ($catalogue as $english => $translated) {
                preg_match_all('/\{[a-z]+\}/', $english, $a);
                preg_match_all('/\{[a-z]+\}/', $translated, $b);
                sort($a[0]);
                sort($b[0]);
                self::assertSame($a[0], $b[0], "$code: placeholders differ in \"$english\"");
            }
        }
        //Every message used in the code must be in the catalogue
        $source = '';
        foreach (glob(__DIR__ . '/../src/*.php') as $file) {
            $source .= file_get_contents($file);
        }
        preg_match_all("/(?:Translator::t|self::t)\\(\\s*'((?:[^'\\\\]|\\\\.)*)'/", $source, $m);
        foreach ($m[1] as $message) {
            $message = stripslashes($message);
            self::assertArrayHasKey($message, $catalogues['nl'], "Missing translation for \"$message\"");
        }
    }

    public function testReportInDutch(): void
    {
        $settings = new Settings();
        $settings->host = 'host.invalid';

        $report = (new Diagnoser($settings))->inLanguage('nl')->run();
        $text = $report->toText();

        self::assertStringContainsString('host.invalid verwijst niet naar een IP-adres.', $text);
        self::assertStringContainsString('Eerste probleem: DNS.', $text);
    }

    /**
     * @param string[] $list
     *
     * @return string[]
     */
    private static function sorted(array $list): array
    {
        sort($list);

        return $list;
    }
}
