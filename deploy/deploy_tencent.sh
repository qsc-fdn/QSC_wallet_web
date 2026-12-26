#!/usr/bin/env bash
# Deploy the QSC web wallet relay and HTTPS proxy to the Tencent node host.
#
# Usage:
#   deploy/deploy_tencent.sh relay    # sync source and start the relay on 127.0.0.1:8090
#   deploy/deploy_tencent.sh https    # nginx + Let's Encrypt IP certificate on 80/443
#   deploy/deploy_tencent.sh all      # relay + https
#   deploy/deploy_tencent.sh status|logs|renew
set -euo pipefail

SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ -f "$SELF_DIR/../QSC_deploy/deploy/host.env" ]; then
  set -a; . "$SELF_DIR/../QSC_deploy/deploy/host.env"; set +a
fi

KEY="${QSC_TENCENT_KEY:?missing QSC_TENCENT_KEY}"
HOST="${QSC_TENCENT_HOST:-170.106.143.251}"
USER_NAME="${QSC_TENCENT_USER:-ubuntu}"
SRC_DIR=/opt/qsc-wallet-web/src
CONF_DIR=/opt/qsc-wallet-web/nginx
ACME_DIR=/opt/qsc-wallet-web/acme
NAME=qsc-wallet-web
TLS_NAME=qsc-wallet-tls
PORT=8090
RPC_PORT=19009

SSH="ssh -T -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15 -i $KEY $USER_NAME@$HOST"
SCP="scp -i $KEY -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -q"

log() { printf '==> %s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
[ -r "$KEY" ] || die "Tencent SSH key not found: $KEY"
[ -d "$SELF_DIR/src/qsc_wallet_web/static" ] || die "run this from the wallet repository"

sync_tree() {
  log "sync wallet source to $HOST:$SRC_DIR"
  local bundle
  bundle=$(mktemp -t qsc-wallet-web).tgz
  trap 'rm -f "${bundle:-}"' RETURN
  tar -czf "$bundle" -C "$SELF_DIR/src" qsc_wallet_web
  $SCP "$bundle" "$USER_NAME@$HOST:/tmp/qsc-wallet-web.tgz"
  $SSH "set -e
sudo mkdir -p $SRC_DIR
sudo rm -rf $SRC_DIR/qsc_wallet_web
sudo tar -xzf /tmp/qsc-wallet-web.tgz -C $SRC_DIR
sudo chmod -R a+rX /opt/qsc-wallet-web
sudo find $SRC_DIR -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true
rm -f /tmp/qsc-wallet-web.tgz"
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
  -e PYTHONUNBUFFERED=1 -e PYTHONPATH=/opt/qsc-wallet-web/src \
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
  local wd
  wd=$(mktemp -d)
  runner_script > "$wd/run"; relay_check_script > "$wd/check"
  chmod 755 "$wd/run" "$wd/check"
  $SCP "$wd/run" "$USER_NAME@$HOST:/tmp/qsc-wallet-web-run"
  $SCP "$wd/check" "$USER_NAME@$HOST:/tmp/qsc-wallet-relay-check"
  rm -rf "$wd"
  $SSH "set -e
sudo install -m 700 /tmp/qsc-wallet-web-run /usr/local/bin/qsc-wallet-web-run
sudo install -m 755 /tmp/qsc-wallet-relay-check /usr/local/bin/qsc-wallet-relay-check
rm -f /tmp/qsc-wallet-web-run /tmp/qsc-wallet-relay-check
printf '%s\n' '*/5 * * * * root /usr/local/bin/qsc-wallet-relay-check' | sudo tee /etc/cron.d/qsc-wallet-relay-check >/dev/null
sudo chmod 644 /etc/cron.d/qsc-wallet-relay-check
sudo systemctl enable --now cron >/dev/null 2>&1 || true"
}

deploy_relay() {
  sync_tree
  install_runner
  log "start the relay"
  $SSH "sudo /usr/local/bin/qsc-wallet-web-run"
  $SSH "curl -sS --max-time 8 http://127.0.0.1:$PORT/api/config; echo"
  log "relay is up on http://127.0.0.1:$PORT"
}

nginx_http_conf() {
  cat <<'CONF'
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name 170.106.143.251;

    location /.well-known/acme-challenge/ {
        root /var/www/certbot;
    }

    location / {
        add_header Content-Type text/plain;
        return 200 "QSC wallet: HTTPS is being set up on this host.\n";
    }
}
CONF
}

nginx_tls_conf() {
  cat <<'CONF'
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name 170.106.143.251;

    location /.well-known/acme-challenge/ {
        root /var/www/certbot;
    }

    location / {
        return 301 https://$host$request_uri;
    }
}

server {
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    http2 on;
    server_name 170.106.143.251;

    ssl_certificate     /etc/letsencrypt/live/170.106.143.251/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/170.106.143.251/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:SSL:2m;
    ssl_session_timeout 1h;

    add_header Strict-Transport-Security "max-age=86400" always;
    add_header X-Content-Type-Options nosniff always;

    client_max_body_size 2m;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto https;
    proxy_read_timeout 120s;
    proxy_connect_timeout 10s;

    location / {
        proxy_pass http://127.0.0.1:8090;
    }
}
CONF
}

start_nginx() {
  $SSH "set -e
sudo docker rm -f $TLS_NAME >/dev/null 2>&1 || true
sudo docker run -d --name $TLS_NAME --network host --restart unless-stopped \
  -v $CONF_DIR/default.conf:/etc/nginx/conf.d/default.conf:ro \
  -v $ACME_DIR:/var/www/certbot:ro \
  -v /etc/letsencrypt:/etc/letsencrypt:ro \
  nginx:alpine >/dev/null
sleep 3"
}

deploy_https() {
  log "install nginx and request the IP certificate"
  local wd
  wd=$(mktemp -d)
  nginx_http_conf > "$wd/http.conf"; nginx_tls_conf > "$wd/tls.conf"; renew_script > "$wd/renew"
  chmod 755 "$wd/renew"
  $SCP "$wd/http.conf" "$USER_NAME@$HOST:/tmp/nginx-http.conf"
  $SCP "$wd/tls.conf" "$USER_NAME@$HOST:/tmp/nginx-tls.conf"
  $SCP "$wd/renew" "$USER_NAME@$HOST:/tmp/qsc-wallet-renew"
  rm -rf "$wd"
  $SSH "set -e
sudo mkdir -p $CONF_DIR $ACME_DIR /etc/letsencrypt /var/lib/letsencrypt
sudo install -m 644 /tmp/nginx-http.conf $CONF_DIR/default.conf
sudo docker pull nginx:alpine >/dev/null
sudo docker pull certbot/certbot >/dev/null
rm -f /tmp/nginx-http.conf"
  start_nginx
  $SSH "curl -s -o /dev/null -w '  port 80 -> %{http_code}\n' --max-time 8 http://127.0.0.1/ || true
set -e
if sudo test -s /etc/letsencrypt/live/$HOST/fullchain.pem; then
  echo '  certificate already exists'
else
  sudo docker run --rm --network host \
    -v /etc/letsencrypt:/etc/letsencrypt \
    -v /var/lib/letsencrypt:/var/lib/letsencrypt \
    -v $ACME_DIR:/var/www/certbot \
    certbot/certbot certonly --webroot -w /var/www/certbot \
    --ip-address $HOST --preferred-profile shortlived \
    --non-interactive --agree-tos --register-unsafely-without-email \
    --config-dir /etc/letsencrypt --work-dir /var/lib/letsencrypt 2>&1 | tail -15
fi
sudo test -s /etc/letsencrypt/live/$HOST/fullchain.pem
sudo install -m 644 /tmp/nginx-tls.conf $CONF_DIR/default.conf
rm -f /tmp/nginx-tls.conf
sudo install -m 755 /tmp/qsc-wallet-renew /usr/local/bin/qsc-wallet-renew
rm -f /tmp/qsc-wallet-renew
sudo docker restart $TLS_NAME >/dev/null
printf '%s\n' '17 3 * * * root /usr/local/bin/qsc-wallet-renew' | sudo tee /etc/cron.d/qsc-wallet-renew >/dev/null
sudo chmod 644 /etc/cron.d/qsc-wallet-renew
sleep 4
sudo docker ps --format '{{.Names}} {{.Status}}' | grep -E '$TLS_NAME|$NAME|qsc-node'
curl -sk -o /dev/null -w '  https://$HOST/ -> %{http_code}\n' --max-time 10 https://$HOST/ || true
echo | openssl s_client -connect 127.0.0.1:443 -servername $HOST 2>/dev/null | openssl x509 -noout -subject -dates -ext subjectAltName 2>/dev/null | head -5"
  log "done: https://$HOST/"
}

status() {
  $SSH "sudo docker ps --format '  {{.Names}} {{.Status}}' | grep -E '$NAME|$TLS_NAME|qsc-node' || true
curl -s -o /dev/null -w '  relay http://127.0.0.1:$PORT/ -> %{http_code}\n' --max-time 8 http://127.0.0.1:$PORT/ || true
curl -sk -o /dev/null -w '  https://$HOST/ -> %{http_code}\n' --max-time 8 https://$HOST/ || true"
}

logs() {
  $SSH "sudo docker logs --tail 60 $NAME 2>&1 | tail -60"
}

case "${1:-all}" in
  relay) deploy_relay ;;
  https) deploy_https ;;
  all) deploy_relay; deploy_https ;;
  status|--status) status ;;
  logs|--logs) logs ;;
  renew) $SSH "sudo /usr/local/bin/qsc-wallet-renew" ;;
  *) die "usage: $0 relay|https|all|status|logs|renew" ;;
esac
