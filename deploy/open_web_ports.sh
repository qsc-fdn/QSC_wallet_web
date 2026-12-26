#!/usr/bin/env bash
# Add the web ports (80 and 443) to the subnet's security list, once.
# Keeps every rule that is already there; safe to run again.
set -euo pipefail
umask 077

OCI=/opt/homebrew/bin/oci
T=ocid1.tenancy.oc1..aaaaaaaavx3x2uf226qkm7tsn74shky6mzikvc72g5l6wkcbvtpqasm6jwcq
VCN=$("$OCI" network vcn list --compartment-id "$T" --query "data[0].id" --raw-output)
SL=$("$OCI" network security-list list --compartment-id "$T" --vcn-id "$VCN" --query "data[0].id" --raw-output)
[ -n "$VCN" ] && [ -n "$SL" ] || { echo "ERROR: could not resolve VCN/security list" >&2; exit 1; }

# Private, unpredictable staging dir instead of fixed /tmp paths.
WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/qsc-sl.XXXXXXXXXX")
chmod 700 "$WORK_DIR"
trap 'rm -rf -- "$WORK_DIR"' EXIT
FULL_JSON="$WORK_DIR/full.json"
RULES_JSON="$WORK_DIR/rules.json"

"$OCI" network security-list get --security-list-id "$SL" > "$FULL_JSON"
chmod 600 "$FULL_JSON"

python3 - "$FULL_JSON" "$RULES_JSON" <<'PY'
import json, sys
full_path, rules_path = sys.argv[1], sys.argv[2]
with open(full_path) as f:
    data = json.load(f)['data']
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
with open(rules_path, 'w') as f:
    json.dump(rules, f, indent=1)
print('added ports:', added or 'none (already open)')
PY
chmod 600 "$RULES_JSON"

if grep -q '"protocol"' "$RULES_JSON"; then
  "$OCI" network security-list update --security-list-id "$SL" \
    --ingress-security-rules "file://$RULES_JSON" --force >/dev/null
  echo "security list updated"
fi
