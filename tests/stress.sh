#!/usr/bin/env bash
# Provoque un problème pour voir réagir le dashboard Grafana.
# Usage : tests/stress.sh cpu|memory|disk|process [durée en secondes, défaut 60]
# Réseau : tests/tcp_retransmit.sh
set -euo pipefail
duration=${2:-60}

case "${1:-}" in
cpu)
    echo "Regarder : attente avant d'obtenir un CPU, PSI CPU"
    stress-ng --cpu $(($(nproc) * 4)) --timeout "${duration}s"
    ;;
memory)
    # Dans un cgroup limité : seul ce test manque de mémoire, pas la machine.
    echo "Regarder : récupération mémoire (memcg), OOM kills"
    systemd-run --user --scope --quiet -p MemoryMax=200M -p MemorySwapMax=0 -p OOMPolicy=continue \
        stress-ng --vm 1 --vm-bytes 400M --vm-keep --timeout "${duration}s" || true
    ;;
disk)
    echo "Regarder : latence, requêtes et débit disque"
    dir=$(mktemp -d ./kestrel-stress.XXXXXX)
    trap 'rm -rf "$dir"' EXIT
    stress-ng --hdd 2 --hdd-bytes 256M --hdd-opts direct --temp-path "$dir" --timeout "${duration}s"
    ;;
process)
    echo "Regarder : processus lancés et terminés"
    stress-ng --exec 2 --timeout "${duration}s"
    ;;
*)
    sed -n '3,4s/^# //p' "$0"
    exit 1
    ;;
esac
