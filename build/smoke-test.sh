#!/bin/sh
# Runs the built PHAR from an empty directory against the scripted test server.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
phar=${1:-$root/phpmailer-diagnose.phar}
dir=$(mktemp -d)
trap 'kill "$server" 2>/dev/null || true; rm -rf "$dir"' EXIT
cp "$phar" "$dir/phpmailer-diagnose.phar"
cd "$dir"

php phpmailer-diagnose.phar --version
php phpmailer-diagnose.phar --help | grep -q '^Usage: phpmailer-diagnose'

php "$root/tests/fake-smtp-server.php" plain > port.txt &
server=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s port.txt ] && break; sleep 0.5; done
port=$(head -n 1 port.txt)

# The test server refuses the sender, so the tool must report a problem (exit code 1)
status=0
php phpmailer-diagnose.phar --host=127.0.0.1 --port="$port" --secure=none --lang=nl \
    --from=a@example.com --to=b@example.com > report.txt || status=$?
cat report.txt
[ "$status" -eq 1 ]
grep -q 'Verbonden met poort' report.txt
grep -q 'PHPMailer [0-9]' report.txt

# The web form: the same archive as a .php file behind PHP's own web server
cp "$(dirname "$phar")/phpmailer-diagnose.php" "$dir/phpmailer-diagnose.php"
php -S 127.0.0.1:28431 -t "$dir" > web.log 2>&1 &
web=$!
trap 'kill "$server" "$web" 2>/dev/null || true; rm -rf "$dir"' EXIT
url=http://127.0.0.1:28431/phpmailer-diagnose.php
for _ in 1 2 3 4 5 6 7 8 9 10; do curl -s -o first.html "$url" && break; sleep 0.5; done
grep -q '<!doctype html>' first.html
# The access code is written next to the page and is not readable through the web server
[ -f phpmailer-diagnose-key.php ]
[ -z "$(curl -s http://127.0.0.1:28431/phpmailer-diagnose-key.php)" ]
code=$(php -r 'echo require "phpmailer-diagnose-key.php";')
[ "$(curl -s -o /dev/null -w '%{http_code}' -d code=wrong-code-wrong-code -d host=127.0.0.1 "$url")" = 403 ]
curl -s -o report.html -d "code=$code" -d host=127.0.0.1 -d "port=$port" -d secure= -d lang=nl -d from=a@example.com "$url"
grep -q 'Verbonden met poort' report.html
# Deleting removes the page and the code
curl -s -o /dev/null -d "code=$code" -d action=delete "$url"
[ ! -e phpmailer-diagnose.php ] && [ ! -e phpmailer-diagnose-key.php ]
echo "PHAR smoke test passed (command line and web page)"
