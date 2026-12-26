#!/usr/bin/env bash
# Installed on the relay host by deploy/setup_https.sh. Renews the short-lived
# IP certificate and reloads nginx when the certificate changed.
set -euo pipefail

if /usr/bin/podman run --rm --pod qsc-wallet-pod \
    -v /etc/letsencrypt:/etc/letsencrypt:Z \
    -v /var/lib/letsencrypt:/var/lib/letsencrypt:Z \
    -v qsc-acme:/var/www/certbot:Z \
    docker.io/certbot/certbot renew --quiet --config-dir /etc/letsencrypt \
    --work-dir /var/lib/letsencrypt; then
  if /usr/bin/podman inspect -f '{{.State.Running}}' qsc-wallet-tls 2>/dev/null | grep -q true; then
    /usr/bin/podman exec qsc-wallet-tls nginx -s reload
  fi
fi
