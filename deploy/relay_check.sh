#!/usr/bin/env bash
# Installed on the relay host. Restarts the relay when the node container gets a
# new address, because the relay talks to the node at that address.
set -u
ENGINE="sudo podman"
node_ip=$($ENGINE inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' qsc-node 2>/dev/null) || exit 0
[ -n "$node_ip" ] || exit 0
cmd=$($ENGINE inspect -f '{{json .Config.Cmd}}' qsc-wallet-web 2>/dev/null) || exit 0
case "$cmd" in
  *"$node_ip"*) ;;
  *) exec /usr/local/bin/qsc-wallet-web-run ;;
esac
