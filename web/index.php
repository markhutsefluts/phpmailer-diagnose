<?php

/**
 * The diagnosis as a web page. This file is the entry point inside phpmailer-diagnose.php.
 */

declare(strict_types=1);

use PHPMailerDiagnose\WebPage;

require __DIR__ . '/../vendor/autoload.php';

//Inside a PHAR, the access code belongs next to the uploaded file, not inside it
$self = class_exists(Phar::class) && '' !== Phar::running(false) ? Phar::running(false) : __FILE__;
$response = (new WebPage($self, $_SERVER, $_POST))->handle();

http_response_code($response['status']);
foreach ($response['headers'] as $name => $value) {
    header($name . ': ' . $value);
}
echo $response['body'];
