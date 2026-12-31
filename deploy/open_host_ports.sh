#!/usr/bin/env bash
# Open 80 and 443 in the host firewall (firewalld) on the relay host.
#
# Host-key pinning (required): the host key must already be present in
# ${QSC_ORACLE_KNOWN_HOSTS:-~/.ssh/known_hosts}. Never use
# StrictHostKeyChecking=no/accept-new; verify the fingerprint out of band
# before pinning a new host.
set -euo pipefail
umask 077
KEY="${QSC_ORACLE_KEY:-$HOME/.ssh/qsc-oracle.key}"
HOST="${QSC_ORACLE_HOST:-your-oracle-host.example.com}"
USER_NAME="${QSC_ORACLE_USER:-opc}"
KNOWN_HOSTS="${QSC_ORACLE_KNOWN_HOSTS:-$HOME/.ssh/known_hosts}"
case $KEY in '~/'*) KEY="$HOME/${KEY#~/}" ;; esac
case $KNOWN_HOSTS in '~/'*) KNOWN_HOSTS="$HOME/${KNOWN_HOSTS#~/}" ;; esac

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
[[ $HOST =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "invalid QSC_ORACLE_HOST: $HOST"
[[ $USER_NAME =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "invalid QSC_ORACLE_USER: $USER_NAME"
case $KEY in -*) die "invalid QSC_ORACLE_KEY (must not start with -)" ;; esac
case $KNOWN_HOSTS in *[[:space:]]*) die "QSC_ORACLE_KNOWN_HOSTS must not contain whitespace" ;; esac
[ -r "$KEY" ] || die "SSH key not found: $KEY"
if [ ! -r "$KNOWN_HOSTS" ]; then
  die "pinned known_hosts file not found: $KNOWN_HOSTS
Pin the host key first (verify the fingerprint out of band), e.g.:
  mkdir -p ~/.ssh && chmod 700 ~/.ssh
  ssh-keyscan -H $HOST >> $KNOWN_HOSTS
  ssh-keygen -lf $KNOWN_HOSTS   # compare against the provider console
Or set QSC_ORACLE_KNOWN_HOSTS to a pinned known_hosts file."
fi
if command -v ssh-keygen >/dev/null 2>&1 \
   && ! ssh-keygen -F "$HOST" -f "$KNOWN_HOSTS" >/dev/null 2>&1; then
  die "host $HOST is not pinned in $KNOWN_HOSTS.
Verify its fingerprint out of band, then pin it, e.g.:
  ssh-keyscan -H $HOST >> $KNOWN_HOSTS
  ssh-keygen -lf $KNOWN_HOSTS   # compare against the provider console
Refusing to connect with unverified host key."
fi

SSH=(ssh -i "$KEY"
  -o BatchMode=yes -o IdentitiesOnly=yes
  -o StrictHostKeyChecking=yes
  -o "UserKnownHostsFile=$KNOWN_HOSTS"
  -o GlobalKnownHostsFile=/dev/null
  -o ConnectTimeout=10
  "$USER_NAME@$HOST")

"${SSH[@]}" 'bash -s' <<'REMOTE'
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
