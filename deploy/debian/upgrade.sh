#!/bin/sh
set -eu
floors=$1
test -s "$floors"
test -z "$(tail -c 1 "$floors")"
test "$(LC_ALL=C grep -c '[^ -~]' "$floors")" -eq 0
apt-get update
apt-get install --yes --no-install-recommends --only-upgrade $(cut -d ' ' -f 1 "$floors")
rows=0
while read -r package floor _; do
    dpkg --compare-versions "$(dpkg-query --show --showformat='${Version}' "$package")" ge "$floor"
    rows=$((rows + 1))
done < "$floors"
test "$rows" -eq "$(wc -l < "$floors")"
apt-get dist-clean
