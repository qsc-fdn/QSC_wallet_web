#!/usr/bin/env bash
# HTTPS now runs on the Tencent node host. Kept for compatibility:
# delegates to deploy_tencent.sh.
set -euo pipefail
SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
case "${1:-all}" in
  --renew-now|renew) exec "$SELF_DIR/deploy_tencent.sh" renew ;;
  all|--all|https) exec "$SELF_DIR/deploy_tencent.sh" https ;;
  *) echo "Usage: deploy/setup_https.sh [--renew-now]"; exit 2 ;;
esac
