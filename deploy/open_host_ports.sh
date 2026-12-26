#!/usr/bin/env bash
# Open 80 and 443 in the host firewall (firewalld) on the relay host.
set -euo pipefail
KEY="${QSC_ORACLE_KEY:-$HOME/Downloads/ssh-key-2026-11-27.key}"
HOST="${QSC_ORACLE_HOST:-151.145.54.229}"
USER_NAME="${QSC_ORACLE_USER:-opc}"
SSH="ssh -i $KEY -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=10 $USER_NAME@$HOST"

$SSH 'bash -s' <<'REMOTE'
set -euo pipefail
echo "== firewalld =="
sudo systemctl is-active firewalld || true
sudo firewall-cmd --state 2>/dev/null || echo "firewalld not running"
sudo firewall-cmd --permanent --add-service=http >/dev/null 2>&1 || true
sudo firewall-cmd --permanent --add-service=https >/dev/null 2>&1 || true
sudo firewall-cmd --reload >/dev/null 2>&1 || true
sudo firewall-cmd --list-services 2>/dev/null || true
sudo firewall-cmd --list-ports 2>/dev/null || true
echo "== listeners =="
sudo ss -ltnp | awk '/:80 |:443 /'
REMOTE
