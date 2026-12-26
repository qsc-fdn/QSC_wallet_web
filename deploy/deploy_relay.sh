#!/usr/bin/env bash
# The wallet relay now runs on the Tencent node host. Kept for compatibility:
# delegates to deploy_tencent.sh.
set -euo pipefail
SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
case "${1:-deploy}" in
  --status|status) exec "$SELF_DIR/deploy_tencent.sh" status ;;
  --logs|logs) exec "$SELF_DIR/deploy_tencent.sh" logs ;;
  deploy|--deploy) exec "$SELF_DIR/deploy_tencent.sh" relay ;;
  -h|--help) echo "Usage: deploy/deploy_relay.sh [status|logs]"; exit 0 ;;
  *) echo "ERROR: the wallet relay is on Tencent; see deploy/deploy_tencent.sh" >&2; exit 2 ;;
esac
