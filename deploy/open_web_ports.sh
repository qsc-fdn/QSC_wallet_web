#!/usr/bin/env bash
# Add the web ports (80 and 443) to the subnet's security list, once.
# Keeps every rule that is already there; safe to run again.
set -euo pipefail

OCI=/opt/homebrew/bin/oci
T=ocid1.tenancy.oc1..aaaaaaaavx3x2uf226qkm7tsn74shky6mzikvc72g5l6wkcbvtpqasm6jwcq
VCN=$("$OCI" network vcn list --compartment-id "$T" --query "data[0].id" --raw-output)
SL=$("$OCI" network security-list list --compartment-id "$T" --vcn-id "$VCN" --query "data[0].id" --raw-output)

"$OCI" network security-list get --security-list-id "$SL" > /tmp/qsc_sl_full.json

python3 - "$SL" <<'PY'
import json, sys
path = '/tmp/qsc_sl_full.json'
data = json.load(open(path))['data']
rules = data.get('ingress-security-rules') or []
have = set()
for rule in rules:
    tcp = rule.get('tcp-options') or {}
    port = (tcp.get('destination-port-range') or {})
    if rule.get('protocol') == '6' and port:
        have.add((port.get('min'), port.get('max')))
added = []
for port, label in ((80, 'HTTP for the certificate check'), (443, 'HTTPS for the wallet')):
    if (port, port) in have or any(a <= port <= b for a, b in have if a and b):
        continue
    rules.append({
        'description': label,
        'is-stateless': False,
        'protocol': '6',
        'source': '0.0.0.0/0',
        'source-type': 'CIDR_BLOCK',
        'tcp-options': {'destination-port-range': {'min': port, 'max': port},
                        'source-port-range': None},
        'icmp-options': None,
        'udp-options': None,
    })
    added.append(port)
json.dump(rules, open('/tmp/qsc_sl_rules.json', 'w'), indent=1)
print('added ports:', added or 'none (already open)')
PY

if grep -q '"protocol"' /tmp/qsc_sl_rules.json; then
  "$OCI" network security-list update --security-list-id "$SL" \
    --ingress-security-rules file:///tmp/qsc_sl_rules.json --force >/dev/null
  echo "security list updated"
fi
