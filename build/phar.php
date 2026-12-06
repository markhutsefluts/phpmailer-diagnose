<?php

/**
 * Builds the tool and PHPMailer into one file that runs with just PHP, in two forms:
 *
 * - phpmailer-diagnose.phar, for the command line;
 * - phpmailer-diagnose.php, the same archive under a name a web server runs, which shows a web page.
 *
 * Usage: php -d phar.readonly=0 build/phar.php [version] [output directory]
 */

declare(strict_types=1);

$root = dirname(__DIR__);
$version = $argv[1] ?? 'dev';
$directory = rtrim($argv[2] ?? $root, '/');
$output = $directory . '/phpmailer-diagnose.phar';
$webOutput = $directory . '/phpmailer-diagnose.php';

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
$add($root . '/web', 'web', '/\.php$/');
//Of PHPMailer only the classes and its licence are needed
$add($work . '/vendor', 'vendor', '#^vendor/(autoload\.php|composer/.+\.php|phpmailer/phpmailer/(src/.+\.php|LICENSE))$#');
$phar->addFile($root . '/LICENSE', 'LICENSE');
$phar->addFromString('VERSION', $version . "\n");
//A "#!" line only belongs at the top of the file that PHP starts with
$phar->addFromString('bin/phpmailer-diagnose', preg_replace('/^#!.*\n/', '', file_get_contents($root . '/bin/phpmailer-diagnose')));

//Started from a web server the same archive shows the web page; no "#!" line there, it would be sent as output
$stub = <<<'STUB'
<?php
$fail = static function ($message) {
    if ('cli' === PHP_SAPI) {
        fwrite(STDERR, $message . "\n");
    } else {
        header('Content-Type: text/plain; charset=utf-8');
        echo $message, "\n";
    }
    exit(2);
};
if (PHP_VERSION_ID < 70400) {
    $fail('phpmailer-diagnose needs PHP 7.4 or newer; this is PHP ' . PHP_VERSION . '.');
}
if (!extension_loaded('openssl')) {
    $fail('phpmailer-diagnose needs the OpenSSL extension of PHP, which is not loaded.');
}
Phar::mapPhar('phpmailer-diagnose.phar');
require 'phar://phpmailer-diagnose.phar/' . ('cli' === PHP_SAPI ? 'bin/phpmailer-diagnose' : 'web/index.php');
__HALT_COMPILER();
STUB;
$phar->setStub($stub);
$phar->setSignatureAlgorithm(Phar::SHA256);
$phar->stopBuffering();

//The web form is this same archive under a name a web server runs
if (is_file($webOutput)) {
    unlink($webOutput);
}
copy($output, $webOutput);
chmod($webOutput, 0644);

//The command-line form also gets a "#!" line, so it can be started by its name
$phar->setStub("#!/usr/bin/env php\n" . $stub);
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

foreach ([$output, $webOutput] as $file) {
    printf("%s (%s, %d kB)\n", $file, $version, (int) ceil(filesize($file) / 1024));
}
