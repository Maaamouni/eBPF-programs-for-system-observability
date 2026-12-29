#!/usr/bin/env bash
# Provoque des retransmissions TCP dans un namespace réseau isolé :
# la perte de paquets ne touche pas le vrai réseau. Pas besoin de sudo.
# Les tracepoints voient toute la machine, donc l'agent les compte quand même.
#
# Avant : lancer l'agent avec sudo (voir docs/ARCHITECTURE.md §6).
set -euo pipefail
URL=${URL:-http://localhost:9100/metrics}

read_metric() {
    curl -sf "$URL" | awk '$1 == "kestrel_tcp_retransmissions_total" {print $2}'
}

before=$(read_metric || true)
if [ -z "$before" ]; then
    echo "SKIP check: kestrel_tcp_retransmissions_total absent (agent lancé avec sudo ?)"
fi

# --kill-child : le serveur Python s'arrête avec le namespace
unshare --user --map-root-user --net --pid --fork --kill-child bash -euo pipefail -c '
    ip link set lo up
    tc qdisc add dev lo root netem loss 10%
    dir=$(mktemp -d); trap "rm -rf $dir" EXIT
    head -c 5000000 /dev/zero > "$dir/data"
    python3 -m http.server 8099 --bind 127.0.0.1 --directory "$dir" >/dev/null 2>&1 &
    sleep 1
    curl -s --retry 5 --retry-connrefused --max-time 20 -o /dev/null http://127.0.0.1:8099/data || true
    awk "/^Tcp:/ && \$13 ~ /[0-9]/ {print \"noyau (namespace) :\", \$13, \"retransmissions\"}" /proc/self/net/snmp
'

[ -n "$before" ] || exit 2
sleep 3 # l'agent lit les maps toutes les 2 s
after=$(read_metric)
echo "agent : $before -> $after"
if [ "$after" -gt "$before" ]; then echo OK; else echo FAIL; exit 1; fi
