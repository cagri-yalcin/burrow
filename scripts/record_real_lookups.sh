#!/usr/bin/env bash
# Records real lookups of real sites, to see whether burrow stays silent about them.
#   sudo scripts/record_real_lookups.sh OUT.pcap
set -uo pipefail
out=${1:?output file}; here=$(dirname "$0")
tcpdump -q -U -i any -w "$out" port 53 2>/dev/null & dump=$!; sleep 1
while read -r site; do
  for q in "$site A" "$site AAAA" "$site HTTPS" "$site MX" "$site TXT" "$site NS" "www.$site A" "www.$site AAAA" "www.$site HTTPS" "_dmarc.$site TXT" "mail.$site A" "api.$site A" "cdn.$site A" "static.$site A" "login.$site A" "m.$site A"; do
    # shellcheck disable=SC2086
    dig +tries=1 +time=2 $q >/dev/null 2>&1 &
  done
  wait $(jobs -p | grep -v "^$dump$") 2>/dev/null
done < "$here/real_sites.txt"
# and the everyday noise of a computer: packages, containers, code
apt-get update >/dev/null 2>&1; pip download -q -d /tmp/pip-x requests flask numpy >/dev/null 2>&1
for u in https://www.wikipedia.org https://github.com https://www.debian.org https://www.python.org https://www.rust-lang.org; do curl -sL -o /dev/null --max-time 10 "$u"; done
sleep 1; kill $dump; wait $dump 2>/dev/null; true
