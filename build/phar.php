<?php

/**
 * Builds phpmailer-diagnose.phar: the tool and PHPMailer in one file that runs with just PHP.
 *
 * Usage: php -d phar.readonly=0 build/phar.php [version] [output file]
 */

declare(strict_types=1);

$root = dirname(__DIR__);
$version = $argv[1] ?? 'dev';
$output = $argv[2] ?? $root . '/phpmailer-diagnose.phar';

if (ini_get('phar.readonly')) {
    fwrite(STDERR, "Run this with: php -d phar.readonly=0 build/phar.php\n");
    exit(2);
}

//Install the runtime dependencies, without PHPUnit, in a copy of the project
$work = sys_get_temp_dir() . '/phpmailer-diagnose-build-' . getmypid();
mkdir($work);
copy($root . '/composer.json', $work . '/composer.json');
//Composer needs the classes there to list them in its class map
mkdir($work . '/src');
foreach (glob($root . '/src/*.php') as $file) {
    copy($file, $work . '/src/' . basename($file));
}
passthru(
    'composer install --no-dev --no-interaction --no-progress --classmap-authoritative --working-dir='
    . escapeshellarg($work),
    $status
);
if (0 !== $status) {
    fwrite(STDERR, "composer install failed\n");
    exit(1);
}

if (is_file($output)) {
    unlink($output);
}
$phar = new Phar($output, 0, 'phpmailer-diagnose.phar');
$phar->startBuffering();

$add = static function (string $dir, string $prefix, string $pattern) use ($phar): void {
    $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS));
    foreach ($files as $file) {
        $local = $prefix . substr($file->getPathname(), strlen($dir));
        if (preg_match($pattern, $local)) {
            $phar->addFile($file->getPathname(), $local);
        }
    }
};
$add($root . '/src', 'src', '/\.php$/');
$add($root . '/lang', 'lang', '/\.php$/');
//Of PHPMailer only the classes and its licence are needed
$add($work . '/vendor', 'vendor', '#^vendor/(autoload\.php|composer/.+\.php|phpmailer/phpmailer/(src/.+\.php|LICENSE))$#');
$phar->addFile($root . '/LICENSE', 'LICENSE');
$phar->addFromString('VERSION', $version . "\n");
//A "#!" line only belongs at the top of the file that PHP starts with
$phar->addFromString('bin/phpmailer-diagnose', preg_replace('/^#!.*\n/', '', file_get_contents($root . '/bin/phpmailer-diagnose')));

$phar->setStub(<<<'STUB'
#!/usr/bin/env php
<?php
if (PHP_VERSION_ID < 70400) {
    fwrite(STDERR, 'phpmailer-diagnose needs PHP 7.4 or newer; this is PHP ' . PHP_VERSION . ".\n");
    exit(2);
}
if (!extension_loaded('openssl')) {
    fwrite(STDERR, "phpmailer-diagnose needs the OpenSSL extension of PHP, which is not loaded.\n");
    exit(2);
}
Phar::mapPhar('phpmailer-diagnose.phar');
require 'phar://phpmailer-diagnose.phar/bin/phpmailer-diagnose';
__HALT_COMPILER();
STUB
);
$phar->setSignatureAlgorithm(Phar::SHA256);
$phar->stopBuffering();
unset($phar);
chmod($output, 0755);

//Remove the working copy
$files = new RecursiveIteratorIterator(
    new RecursiveDirectoryIterator($work, FilesystemIterator::SKIP_DOTS),
    RecursiveIteratorIterator::CHILD_FIRST
);
foreach ($files as $file) {
    $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
}
rmdir($work);

printf("%s (%s, %d kB)\n", $output, $version, (int) ceil(filesize($output) / 1024));
