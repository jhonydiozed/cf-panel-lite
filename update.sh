#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID == 0 && "$(pwd -P)" == /opt/cf-panel-lite ]] || { echo "Execute como root em /opt/cf-panel-lite."; exit 1; }
[[ -z "$(git status --porcelain --untracked-files=no)" ]] || { echo "Há alterações locais; faça backup/revise antes."; exit 1; }
[[ "$(git branch --show-current)" == main ]] || { echo "Use a branch main."; exit 1; }
git fetch origin main
git merge-base --is-ancestor HEAD origin/main || { echo "Histórico divergente; atualização cancelada."; exit 1; }
# Test the candidate in an isolated checkout before touching the installed code.
tmp=$(mktemp -d)
stopped=0
finish() {
    rm -rf "$tmp"
    if [[ "$stopped" == 1 ]]; then
        systemctl start cf-panel-lite-web.service cf-panel-lite-worker.timer || true
    fi
}
trap finish EXIT
git archive origin/main | tar -x -C "$tmp"
(cd "$tmp" && /usr/bin/python3 -m unittest discover -s tests -v && bash -n install.sh update.sh)
systemctl stop cf-panel-lite-worker.timer
stopped=1
# Let the current oneshot finish naturally instead of interrupting remote writes.
for i in $(seq 1 900); do
    s=$(systemctl show -p ActiveState --value cf-panel-lite-worker.service)
    [[ "$s" == activating || "$s" == active || "$s" == deactivating ]] || break
    sleep 1
done
s=$(systemctl show -p ActiveState --value cf-panel-lite-worker.service)
if [[ "$s" == activating || "$s" == active || "$s" == deactivating ]]; then
    systemctl start cf-panel-lite-worker.timer
    echo "Worker ainda ativo; atualização cancelada."; exit 1
fi
systemctl stop cf-panel-lite-web.service
backup="/var/backups/cf-panel-lite/$(date -u +%Y%m%d-%H%M%S)"
install -d -m 0700 "$backup"
/usr/bin/python3 manage.py backup "$backup/state.db"
install -m 0600 /var/lib/cf-panel-lite/secret.key "$backup/secret.key"
old=$(git rev-parse HEAD)
echo "$old" > "$backup/commit"
if ! git merge --ff-only origin/main; then
    systemctl start cf-panel-lite-web.service cf-panel-lite-worker.timer
    exit 1
fi
install -m 0644 systemd/cf-panel-lite-web.service /etc/systemd/system/
install -m 0644 systemd/cf-panel-lite-worker.service /etc/systemd/system/
install -m 0644 systemd/cf-panel-lite-worker.timer /etc/systemd/system/
systemctl daemon-reload
systemctl start cf-panel-lite-web.service cf-panel-lite-worker.timer
stopped=0
echo "CF Panel Lite atualizado: $(git rev-parse --short HEAD)"
echo "Backup protegido: $backup"
