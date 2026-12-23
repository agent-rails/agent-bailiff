#!/bin/sh
set -euf
floors=$1
test -s "$floors"
test "$(tail -c 1 "$floors" | wc -l)" -eq 1
test "$(LC_ALL=C tr -d '\n -~' < "$floors" | wc -c)" -eq 0
test "$(LC_ALL=C grep -cvE '^[a-z0-9][a-z0-9.+-]*[a-z0-9] ([0-9]+:)?[0-9][A-Za-z0-9.+~-]* CVE-[0-9]{4}-[0-9]+(,CVE-[0-9]{4}-[0-9]+)* [0-9]{4}-[0-9]{2}-[0-9]{2}$' "$floors")" -eq 0
apt-get update
apt-get install --yes --no-install-recommends --only-upgrade $(cut -d ' ' -f 1 "$floors")
rows=0
while read -r package floor _; do
    dpkg --compare-versions "$(dpkg-query --show --showformat='${Version}' "$package")" ge "$floor"
    rows=$((rows + 1))
done < "$floors"
test "$rows" -eq "$(wc -l < "$floors")"
apt-get dist-clean
