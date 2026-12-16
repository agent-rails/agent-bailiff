#!/bin/sh
set -eu
floors=$1
apt-get update
apt-get install --yes --no-install-recommends --only-upgrade $(cut -d ' ' -f 1 "$floors")
while read -r package floor _; do
    dpkg --compare-versions "$(dpkg-query --show --showformat='${Version}' "$package")" ge "$floor"
done < "$floors"
apt-get dist-clean
