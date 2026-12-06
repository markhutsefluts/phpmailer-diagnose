<?php

declare(strict_types=1);

namespace PHPMailerDiagnose;

/**
 * Translates the English messages, which double as message IDs, into another language.
 * Placeholders look like {name}. Missing translations fall back to English.
 */
final class Translator
{
    /** @var string */
    private static $language = 'en';

    /** @var array<string, array<string, string>> */
    private static $catalogues = [];

    /**
     * @return string[] Supported language codes
     */
    public static function languages(): array
    {
        $codes = ['en'];
        //Not glob(): it finds nothing inside a PHAR
        foreach (scandir(__DIR__ . '/../lang') ?: [] as $file) {
            if ('.php' === substr($file, -4)) {
                $codes[] = basename($file, '.php');
            }
        }

        return $codes;
    }

    /**
     * Set the language, e.g. "nl", "de", "fr", "es" or "nl_NL.UTF-8". Unknown languages fall back to English.
     */
    public static function setLanguage(string $language): void
    {
        $code = strtolower(substr((string) preg_replace('/[^a-zA-Z].*$/', '', $language), 0, 2));
        self::$language = in_array($code, self::languages(), true) ? $code : 'en';
    }

    public static function language(): string
    {
        return self::$language;
    }

    /**
     * @param array<string, string|int> $vars
     */
    public static function t(string $message, array $vars = []): string
    {
        $text = $message;
        if ('en' !== self::$language) {
            if (!isset(self::$catalogues[self::$language])) {
                $file = __DIR__ . '/../lang/' . self::$language . '.php';
                self::$catalogues[self::$language] = is_file($file) ? (array) require $file : [];
            }
            $text = self::$catalogues[self::$language][$message] ?? $message;
        }
        $replace = [];
        foreach ($vars as $key => $value) {
            $replace['{' . $key . '}'] = (string) $value;
        }

        return strtr($text, $replace);
    }
}
