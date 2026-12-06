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
echo "PHAR smoke test passed"
