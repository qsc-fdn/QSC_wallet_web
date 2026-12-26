#!/usr/bin/env bash
# Deploy the QSC web wallet relay and HTTPS proxy to the Tencent node host.
#
# Usage:
#   deploy/deploy_tencent.sh relay    # sync source and start the relay on 127.0.0.1:8090
#   deploy/deploy_tencent.sh https    # nginx + Let's Encrypt IP certificate on 80/443
#   deploy/deploy_tencent.sh all      # relay + https
#   deploy/deploy_tencent.sh status|logs|renew
#
# Host-key pinning (required): the host key must already be present in
# ${QSC_TENCENT_KNOWN_HOSTS:-~/.ssh/known_hosts}. This script never uses
# StrictHostKeyChecking=accept-new/no. Pin a new host only after verifying
# its fingerprint out of band, e.g.:
#   ssh-keyscan -H <host> >> ~/.ssh/known_hosts   # then verify the fingerprint
#   ssh-keygen -lf ~/.ssh/known_hosts
set -euo pipefail
umask 077

SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

log() { printf '==> %s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

# --- host.env: parse as data, never source/eval it -------------------------
# Only allowlisted KEY=VALUE lines are accepted. Values are never expanded
# or executed; shell metacharacters are rejected. Variables already set in
# the environment take precedence over host.env.
load_host_env() {
  local file=$1 line key value
  while IFS= read -r line || [ -n "$line" ]; do
    line=${line%$'\r'}
    case $line in
      ''|'#'*) continue ;;
      'export '*) line=${line#export } ;;
    esac
    case $line in
      *=*) ;;
      *) die "invalid line in $file (expected KEY=VALUE): refusing to parse" ;;
    esac
    key=${line%%=*}
    value=${line#*=}
    case $key in
      QSC_TENCENT_KEY|QSC_TENCENT_HOST|QSC_TENCENT_USER|QSC_TENCENT_KNOWN_HOSTS) ;;
      *) die "refusing non-allowlisted key in $file: $key" ;;
    esac
    # Strip one pair of matching quotes; reject anything that would need
    # shell expansion or could break out of a value.
    case $value in
      \"*\") value=${value#\"}; value=${value%\"} ;;
      \'*\') value=${value#\'}; value=${value%\'} ;;
      *[[:space:]\$\`\;\'\"\&\|\<\>\(\)\\]*)
        die "unsafe unquoted value for $key in $file (quote it or remove shell metacharacters)" ;;
    esac
    case $value in
      *[\$\`\\]*|*$'\n'*) die "unsafe value for $key in $file" ;;
    esac
    if [ -z "${!key:-}" ]; then
      printf -v "$key" '%s' "$value"
      export "$key"
    fi
  done < "$file"
}

if [ -f "$SELF_DIR/../QSC_deploy/deploy/host.env" ]; then
  load_host_env "$SELF_DIR/../QSC_deploy/deploy/host.env"
fi

KEY="${QSC_TENCENT_KEY:?missing QSC_TENCENT_KEY}"
HOST="${QSC_TENCENT_HOST:-170.106.143.251}"
USER_NAME="${QSC_TENCENT_USER:-ubuntu}"
KNOWN_HOSTS="${QSC_TENCENT_KNOWN_HOSTS:-$HOME/.ssh/known_hosts}"
# Expand a leading ~/ ourselves (values are data; the shell never sees them).
case $KEY in '~/'*) KEY="$HOME/${KEY#~/}" ;; esac
case $KNOWN_HOSTS in '~/'*) KNOWN_HOSTS="$HOME/${KNOWN_HOSTS#~/}" ;; esac

SRC_DIR=/opt/qsc-wallet-web/src
CONF_DIR=/opt/qsc-wallet-web/nginx
ACME_DIR=/opt/qsc-wallet-web/acme
NAME=qsc-wallet-web
TLS_NAME=qsc-wallet-tls
PORT=8090
RPC_PORT=19009

# Validate identifiers before they reach ssh/scp argv or a remote command.
[[ $HOST =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "invalid QSC_TENCENT_HOST: $HOST"
[[ $USER_NAME =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "invalid QSC_TENCENT_USER: $USER_NAME"
case $KEY in -*) die "invalid QSC_TENCENT_KEY (must not start with -)" ;; esac
case $KNOWN_HOSTS in *[[:space:]]*) die "QSC_TENCENT_KNOWN_HOSTS must not contain whitespace" ;; esac
[ -r "$KEY" ] || die "Tencent SSH key not found: $KEY"
[ -d "$SELF_DIR/src/qsc_wallet_web/static" ] || die "run this from the wallet repository"

# --- strict, pinned host-key checking --------------------------------------
if [ ! -r "$KNOWN_HOSTS" ]; then
  die "pinned known_hosts file not found: $KNOWN_HOSTS
Pin the host key first (verify the fingerprint out of band), e.g.:
  mkdir -p ~/.ssh && chmod 700 ~/.ssh
  ssh-keyscan -H $HOST >> $KNOWN_HOSTS
  ssh-keygen -lf $KNOWN_HOSTS   # compare against the provider console
Or set QSC_TENCENT_KNOWN_HOSTS to a pinned known_hosts file."
fi
if command -v ssh-keygen >/dev/null 2>&1; then
  if ! ssh-keygen -F "$HOST" -f "$KNOWN_HOSTS" >/dev/null 2>&1; then
    die "host $HOST is not pinned in $KNOWN_HOSTS.
Verify its fingerprint out of band, then pin it, e.g.:
  ssh-keyscan -H $HOST >> $KNOWN_HOSTS
  ssh-keygen -lf $KNOWN_HOSTS   # compare against the provider console
Refusing to connect with unverified host key (no accept-new)."
  fi
fi

SSH=(ssh -T
  -o BatchMode=yes -o IdentitiesOnly=yes
  -o StrictHostKeyChecking=yes
  -o "UserKnownHostsFile=$KNOWN_HOSTS"
  -o GlobalKnownHostsFile=/dev/null
  -o ConnectTimeout=15
  -i "$KEY" "$USER_NAME@$HOST")
SCP=(scp
  -i "$KEY"
  -o BatchMode=yes -o IdentitiesOnly=yes
  -o StrictHostKeyChecking=yes
  -o "UserKnownHostsFile=$KNOWN_HOSTS"
  -o GlobalKnownHostsFile=/dev/null
  -q)

remote() { "${SSH[@]}" "$@"; }
upload() { "${SCP[@]}" "$1" "$USER_NAME@$HOST:$2"; }

# --- staging dirs: unpredictable, private, cleaned up ----------------------
LOCAL_STAGE=""
REMOTE_STAGE=""
cleanup_stages() {
  if [ -n "$REMOTE_STAGE" ]; then
    # REMOTE_STAGE is regex-validated in make_remote_stage before use.
    remote "rm -rf -- '$REMOTE_STAGE'" >/dev/null 2>&1 || true
    REMOTE_STAGE=""
  fi
  if [ -n "$LOCAL_STAGE" ]; then
    rm -rf -- "$LOCAL_STAGE" || true
    LOCAL_STAGE=""
  fi
}
trap cleanup_stages EXIT

make_local_stage() {
  local dir
  dir=$(mktemp -d "${TMPDIR:-/tmp}/qsc-wallet-deploy.XXXXXXXXXX")
  chmod 700 "$dir"
  LOCAL_STAGE=$dir
}

make_remote_stage() {
  local stage
  stage=$(remote 'umask 077; mktemp -d /tmp/qsc-wallet-deploy.XXXXXXXXXX')
  [[ $stage =~ ^/tmp/qsc-wallet-deploy\.[A-Za-z0-9]+$ ]] \
    || die "unexpected remote staging path: $stage"
  REMOTE_STAGE=$stage
}

sha256_file() {
  local hash
  if command -v sha256sum >/dev/null 2>&1; then
    hash=$(sha256sum "$1" | awk '{print $1}')
  elif command -v shasum >/dev/null 2>&1; then
    hash=$(shasum -a 256 "$1" | awk '{print $1}')
  else
    die "need sha256sum or shasum to verify uploads"
  fi
  [[ $hash =~ ^[0-9a-f]{64}$ ]] || die "could not compute sha256 of $1"
  printf '%s\n' "$hash"
}

sync_tree() {
  log "sync wallet source to $HOST:$SRC_DIR"
  local wd bundle hash stage
  # Refuse to ship symlinks, hardlinks, special files, or secret-like files
  # that happen to be sitting in a dirty working tree.
  if find "$SELF_DIR/src/qsc_wallet_web" \( -type l -o -type b -o -type c -o -type p -o -type s \) -print | grep -q .; then
    die "refusing to deploy: symlink/special file under src/qsc_wallet_web"
  fi
  if find "$SELF_DIR/src/qsc_wallet_web" -type f -links +1 -print | grep -q .; then
    die "refusing to deploy: hardlinked file under src/qsc_wallet_web"
  fi
  if find "$SELF_DIR/src/qsc_wallet_web" \( \
        -name '*.key' -o -name '*.pem' -o -name '*.p12' -o -name '*.pfx' \
        -o -name '.env' -o -name '.env.*' -o -name 'host.env' \
        -o -name 'wallet.json' -o -name 'id_rsa*' -o -name 'id_ed25519*' \
      \) -print | grep -q .; then
    die "refusing to deploy: secret-like file under src/qsc_wallet_web"
  fi
  make_local_stage; wd=$LOCAL_STAGE
  bundle="$wd/bundle.tgz"
  tar --exclude='__pycache__' --exclude='*.pyc' --exclude='.DS_Store' \
      -czf "$bundle" -C "$SELF_DIR/src" qsc_wallet_web
  chmod 600 "$bundle"
  hash=$(sha256_file "$bundle")
  make_remote_stage; stage=$REMOTE_STAGE
  upload "$bundle" "$stage/bundle.tgz"
  # Verify the bundle hash and inspect the tar listing as the unprivileged
  # user before anything is extracted or installed as root.
  remote bash -s -- "$stage" "$hash" "$SRC_DIR" <<'REMOTE'
set -eu
umask 077
stage=$1; expected=$2; src_dir=$3
[ -d "$stage" ] && [ ! -L "$stage" ]
[ "$(stat -c %a "$stage")" = "700" ] || { echo "staging dir is not 0700" >&2; exit 1; }
actual=$(sha256sum "$stage/bundle.tgz" | awk '{print $1}')
[ "$actual" = "$expected" ] || { echo "bundle sha256 mismatch; refusing to extract" >&2; exit 1; }
tar -tzf "$stage/bundle.tgz" > "$stage/list.txt"
while IFS= read -r entry; do
  case $entry in
    /*|..|../*|*/..|*/../*) echo "unsafe tar entry: $entry" >&2; exit 1 ;;
    qsc_wallet_web|qsc_wallet_web/*) ;;
    *) echo "unexpected tar entry: $entry" >&2; exit 1 ;;
  esac
done < "$stage/list.txt"
tar -tvzf "$stage/bundle.tgz" > "$stage/types.txt"
while IFS= read -r line; do
  case $line in
    [-d]*) ;;
    *) echo "refusing non-regular tar entry: $line" >&2; exit 1 ;;
  esac
done < "$stage/types.txt"
mkdir -m 700 "$stage/extract"
tar --no-same-owner --no-same-permissions -xzf "$stage/bundle.tgz" -C "$stage/extract"
if find "$stage/extract" ! -type f ! -type d -print | grep -q .; then
  echo "extracted tree contains symlink/special file" >&2; exit 1
fi
find "$stage/extract" -type d -exec chmod 755 {} +
find "$stage/extract" -type f -exec chmod 644 {} +
# Root install: stage the new tree next to the old one, normalize ownership
# and modes, then swap. Nothing under the target is group/other-writable.
sudo install -d -o root -g root -m 755 /opt/qsc-wallet-web "$src_dir"
new_dir=$(sudo mktemp -d "$src_dir/.qsc_wallet_web.new.XXXXXXXXXX")
sudo cp -a "$stage/extract/qsc_wallet_web/." "$new_dir/"
sudo chown -R root:root "$new_dir"
sudo find "$new_dir" -type d -exec chmod 755 {} +
sudo find "$new_dir" -type f -exec chmod 644 {} +
sudo rm -rf "$src_dir/qsc_wallet_web"
sudo mv "$new_dir" "$src_dir/qsc_wallet_web"
sudo chmod 755 /opt/qsc-wallet-web "$src_dir" "$src_dir/qsc_wallet_web"
REMOTE
  cleanup_stages
}

runner_script() {
  cat <<'RUNNER'
#!/usr/bin/env bash
# Installed by deploy/deploy_tencent.sh. Starts the wallet relay container.
set -eu
ENGINE="sudo docker"
image=$($ENGINE inspect -f '{{.Image}}' qsc-node) || { echo 'qsc-node container is not running' >&2; exit 1; }
exec 9>/run/qsc-wallet-web.lock
flock 9
$ENGINE rm -f qsc-wallet-web >/dev/null 2>&1 || true
$ENGINE run -d --name qsc-wallet-web --restart unless-stopped --network host --memory=512m --no-healthcheck \
  -e PYTHONUNBUFFERED=1 -e PYTHONPATH=/opt/qsc-wallet-web/src -e QSC_TRUST_PROXY=1 \
  -v /opt/qsc-wallet-web/src:/opt/qsc-wallet-web/src:ro \
  --entrypoint /usr/local/bin/python "$image" -m qsc_wallet_web \
  --rpc-host 127.0.0.1 --rpc-port 19009 --bind 127.0.0.1 --port 8090 >/dev/null
for _ in $(seq 1 40); do
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:8090/api/config 2>/dev/null || true)
  [ "$code" = "200" ] && exit 0
  sleep 1
done
echo 'the wallet relay did not answer on :8090 within 40 s' >&2
$ENGINE logs --tail 30 qsc-wallet-web >&2 || true
exit 1
RUNNER
}

relay_check_script() {
  cat <<'CHECK'
#!/usr/bin/env bash
set -eu
ENGINE="sudo docker"
node_image=$($ENGINE inspect -f '{{.Image}}' qsc-node 2>/dev/null || true)
wallet_image=$($ENGINE inspect -f '{{.Image}}' qsc-wallet-web 2>/dev/null || true)
running=$($ENGINE inspect -f '{{.State.Running}}' qsc-wallet-web 2>/dev/null || true)
if [ "$running" = "true" ] && [ "$wallet_image" = "$node_image" ] && \
   curl -fsS --max-time 8 http://127.0.0.1:8090/api/config >/dev/null 2>&1; then
  exit 0
fi
sudo /usr/local/bin/qsc-wallet-web-run
CHECK
}

renew_script() {
  cat <<'RENEW'
#!/usr/bin/env bash
set -eu
if sudo docker run --rm --network host \
    -v /etc/letsencrypt:/etc/letsencrypt \
    -v /var/lib/letsencrypt:/var/lib/letsencrypt \
    -v /opt/qsc-wallet-web/acme:/var/www/certbot \
    certbot/certbot renew --quiet --config-dir /etc/letsencrypt \
    --work-dir /var/lib/letsencrypt; then
  if [ "$(sudo docker inspect -f '{{.State.Running}}' qsc-wallet-tls 2>/dev/null || true)" = true ]; then
    sudo docker exec qsc-wallet-tls nginx -s reload
  fi
fi
RENEW
}

install_runner() {
  log "install the relay runner and watchdog"
  local wd stage run_hash check_hash cron_hash
  make_local_stage; wd=$LOCAL_STAGE
  runner_script > "$wd/run"; relay_check_script > "$wd/check"
  printf '%s\n' '*/5 * * * * root /usr/local/bin/qsc-wallet-relay-check' > "$wd/cron"
  chmod 600 "$wd/run" "$wd/check" "$wd/cron"
  run_hash=$(sha256_file "$wd/run")
  check_hash=$(sha256_file "$wd/check")
  cron_hash=$(sha256_file "$wd/cron")
  make_remote_stage; stage=$REMOTE_STAGE
  upload "$wd/run" "$stage/run"
  upload "$wd/check" "$stage/check"
  upload "$wd/cron" "$stage/cron"
  remote bash -s -- "$stage" "$run_hash" "$check_hash" "$cron_hash" <<'REMOTE'
set -eu
umask 077
stage=$1
[ -d "$stage" ] && [ ! -L "$stage" ]
[ "$(stat -c %a "$stage")" = "700" ] || { echo "staging dir is not 0700" >&2; exit 1; }
verify() {
  actual=$(sha256sum "$1" | awk '{print $1}')
  [ "$actual" = "$2" ] || { echo "sha256 mismatch for $1; refusing root install" >&2; exit 1; }
}
verify "$stage/run" "$2"
verify "$stage/check" "$3"
verify "$stage/cron" "$4"
sudo install -o root -g root -m 700 "$stage/run" /usr/local/bin/qsc-wallet-web-run
sudo install -o root -g root -m 755 "$stage/check" /usr/local/bin/qsc-wallet-relay-check
sudo install -o root -g root -m 644 "$stage/cron" /etc/cron.d/qsc-wallet-relay-check
sudo systemctl enable --now cron >/dev/null 2>&1 || true
REMOTE
  cleanup_stages
}

deploy_relay() {
  sync_tree
  install_runner
  log "start the relay"
  remote "sudo /usr/local/bin/qsc-wallet-web-run"
  remote "curl -sS --max-time 8 http://127.0.0.1:$PORT/api/config; echo"
  log "relay is up on http://127.0.0.1:$PORT"
}

nginx_http_conf() {
  cat <<'CONF'
# Rate-limit zones live in the http context (this file is included from
# conf.d by the stock nginx image).
limit_req_zone $binary_remote_addr zone=qsc_wallet_req:10m rate=10r/s;
limit_conn_zone $binary_remote_addr zone=qsc_wallet_conn:10m;

server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name 170.106.143.251;
    server_tokens off;
    limit_conn qsc_wallet_conn 20;

    location /.well-known/acme-challenge/ {
        root /var/www/certbot;
    }

    location / {
        limit_req zone=qsc_wallet_req burst=20 nodelay;
        add_header Content-Type text/plain;
        return 200 "QSC wallet: HTTPS is being set up on this host.\n";
    }
}
CONF
}

nginx_tls_conf() {
  cat <<'CONF'
# Rate-limit zones live in the http context (this file is included from
# conf.d by the stock nginx image).
limit_req_zone $binary_remote_addr zone=qsc_wallet_req:10m rate=10r/s;
limit_conn_zone $binary_remote_addr zone=qsc_wallet_conn:10m;

server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name 170.106.143.251;
    server_tokens off;
    limit_conn qsc_wallet_conn 20;

    location /.well-known/acme-challenge/ {
        root /var/www/certbot;
    }

    location / {
        limit_req zone=qsc_wallet_req burst=20 nodelay;
        return 301 https://$host$request_uri;
    }
}

server {
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    http2 on;
    server_name 170.106.143.251;
    server_tokens off;
    limit_conn qsc_wallet_conn 20;

    ssl_certificate     /etc/letsencrypt/live/170.106.143.251/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/170.106.143.251/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:SSL:2m;
    ssl_session_timeout 1h;

    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header X-Content-Type-Options nosniff always;

    client_max_body_size 2m;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto https;
    proxy_read_timeout 120s;
    proxy_connect_timeout 10s;

    location / {
        limit_req zone=qsc_wallet_req burst=20 nodelay;
        proxy_pass http://127.0.0.1:8090;
    }
}
CONF
}

start_nginx() {
  remote bash -s -- "$TLS_NAME" "$CONF_DIR" "$ACME_DIR" <<'REMOTE'
set -eu
tls_name=$1; conf_dir=$2; acme_dir=$3
sudo docker rm -f "$tls_name" >/dev/null 2>&1 || true
sudo docker run -d --name "$tls_name" --network host --restart unless-stopped \
  -v "$conf_dir/default.conf:/etc/nginx/conf.d/default.conf:ro" \
  -v "$acme_dir:/var/www/certbot:ro" \
  -v /etc/letsencrypt:/etc/letsencrypt:ro \
  nginx:alpine >/dev/null
sleep 3
REMOTE
}

deploy_https() {
  log "install nginx and request the IP certificate"
  local wd stage http_hash tls_hash renew_hash cron_hash
  make_local_stage; wd=$LOCAL_STAGE
  nginx_http_conf > "$wd/http.conf"; nginx_tls_conf > "$wd/tls.conf"; renew_script > "$wd/renew"
  printf '%s\n' '17 3 * * * root /usr/local/bin/qsc-wallet-renew' > "$wd/cron"
  chmod 600 "$wd/http.conf" "$wd/tls.conf" "$wd/renew" "$wd/cron"
  http_hash=$(sha256_file "$wd/http.conf")
  tls_hash=$(sha256_file "$wd/tls.conf")
  renew_hash=$(sha256_file "$wd/renew")
  cron_hash=$(sha256_file "$wd/cron")
  make_remote_stage; stage=$REMOTE_STAGE
  upload "$wd/http.conf" "$stage/http.conf"
  upload "$wd/tls.conf" "$stage/tls.conf"
  upload "$wd/renew" "$stage/renew"
  upload "$wd/cron" "$stage/cron"
  remote bash -s -- "$stage" "$http_hash" "$tls_hash" "$renew_hash" "$cron_hash" \
      "$CONF_DIR" "$ACME_DIR" <<'REMOTE'
set -eu
umask 077
stage=$1; conf_dir=$6; acme_dir=$7
[ -d "$stage" ] && [ ! -L "$stage" ]
[ "$(stat -c %a "$stage")" = "700" ] || { echo "staging dir is not 0700" >&2; exit 1; }
verify() {
  actual=$(sha256sum "$1" | awk '{print $1}')
  [ "$actual" = "$2" ] || { echo "sha256 mismatch for $1; refusing root install" >&2; exit 1; }
}
verify "$stage/http.conf" "$2"
verify "$stage/tls.conf" "$3"
verify "$stage/renew" "$4"
verify "$stage/cron" "$5"
sudo install -d -o root -g root -m 755 /opt/qsc-wallet-web "$conf_dir" "$acme_dir" \
  /etc/letsencrypt /var/lib/letsencrypt
sudo install -o root -g root -m 644 "$stage/http.conf" "$conf_dir/default.conf"
sudo docker pull nginx:alpine >/dev/null
sudo docker pull certbot/certbot >/dev/null
REMOTE
  start_nginx
  remote bash -s -- "$stage" "$tls_hash" "$renew_hash" "$cron_hash" \
      "$HOST" "$CONF_DIR" "$ACME_DIR" "$TLS_NAME" "$NAME" <<'REMOTE'
set -eu
set -o pipefail
umask 077
stage=$1; host=$5; conf_dir=$6; acme_dir=$7; tls_name=$8; name=$9
curl -s -o /dev/null -w '  port 80 -> %{http_code}\n' --max-time 8 http://127.0.0.1/ || true
if sudo test -s "/etc/letsencrypt/live/$host/fullchain.pem"; then
  echo '  certificate already exists'
else
  sudo docker run --rm --network host \
    -v /etc/letsencrypt:/etc/letsencrypt \
    -v /var/lib/letsencrypt:/var/lib/letsencrypt \
    -v "$acme_dir:/var/www/certbot" \
    certbot/certbot certonly --webroot -w /var/www/certbot \
    --ip-address "$host" --preferred-profile shortlived \
    --non-interactive --agree-tos --register-unsafely-without-email \
    --config-dir /etc/letsencrypt --work-dir /var/lib/letsencrypt 2>&1 | tail -15
fi
sudo test -s "/etc/letsencrypt/live/$host/fullchain.pem"
# Re-verify immediately before the root installs.
verify() {
  actual=$(sha256sum "$1" | awk '{print $1}')
  [ "$actual" = "$2" ] || { echo "sha256 mismatch for $1; refusing root install" >&2; exit 1; }
}
verify "$stage/tls.conf" "$2"
verify "$stage/renew" "$3"
verify "$stage/cron" "$4"
sudo install -o root -g root -m 644 "$stage/tls.conf" "$conf_dir/default.conf"
sudo install -o root -g root -m 755 "$stage/renew" /usr/local/bin/qsc-wallet-renew
sudo install -o root -g root -m 644 "$stage/cron" /etc/cron.d/qsc-wallet-renew
sudo docker restart "$tls_name" >/dev/null
sleep 4
sudo docker ps --format '{{.Names}} {{.Status}}' | grep -E "$tls_name|$name|qsc-node"
# Certificate verification is on (no -k): a bad/expired/mismatched cert fails.
curl -sS -o /dev/null -w "  https://$host/ -> %{http_code}\n" --max-time 10 "https://$host/"
echo | openssl s_client -connect 127.0.0.1:443 -servername "$host" \
    -verify_hostname "$host" -verify_return_error 2>/dev/null \
  | openssl x509 -noout -subject -dates -ext subjectAltName 2>/dev/null | head -5
REMOTE
  cleanup_stages
  log "done: https://$HOST/"
}

status() {
  remote bash -s -- "$NAME" "$TLS_NAME" "$PORT" "$HOST" <<'REMOTE'
name=$1; tls_name=$2; port=$3; host=$4
sudo docker ps --format '  {{.Names}} {{.Status}}' | grep -E "$name|$tls_name|qsc-node" || true
curl -s -o /dev/null -w "  relay http://127.0.0.1:$port/ -> %{http_code}\n" --max-time 8 "http://127.0.0.1:$port/" || true
# No -k: 000 here means TLS verification (or the connection) failed.
curl -s -o /dev/null -w "  https://$host/ -> %{http_code}\n" --max-time 8 "https://$host/" || true
REMOTE
}

logs() {
  remote "sudo docker logs --tail 60 $NAME 2>&1 | tail -60"
}

case "${1:-all}" in
  relay) deploy_relay ;;
  https) deploy_https ;;
  all) deploy_relay; deploy_https ;;
  status|--status) status ;;
  logs|--logs) logs ;;
  renew) remote "sudo /usr/local/bin/qsc-wallet-renew" ;;
  *) die "usage: $0 relay|https|all|status|logs|renew" ;;
esac
