#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID == 0 ]] || { echo "Execute como root."; exit 1; }
[[ "$(pwd -P)" == /opt/cf-panel-lite ]] || { echo "Clone em /opt/cf-panel-lite antes de instalar."; exit 1; }
apt-get update
apt-get install -y python3 python3-pymysql python3-cryptography gunicorn git ca-certificates
# The existing CF Panel, PHP, nginx and MariaDB are not modified.
id cfpanellite >/dev/null 2>&1 || useradd --system --home-dir /var/lib/cf-panel-lite --shell /usr/sbin/nologin cfpanellite
install -d -m 0700 -o cfpanellite -g cfpanellite /var/lib/cf-panel-lite
/usr/bin/python3 -m unittest discover -s tests -v
runuser -u cfpanellite -- /usr/bin/python3 manage.py init
if ! runuser -u cfpanellite -- /usr/bin/python3 -c 'import contextlib,core; c=core.db(); assert core.meta(c,"admin_hash")' >/dev/null 2>&1; then
    runuser -u cfpanellite -- /usr/bin/python3 manage.py password
fi
install -m 0644 systemd/cf-panel-lite-web.service /etc/systemd/system/
install -m 0644 systemd/cf-panel-lite-worker.service /etc/systemd/system/
install -m 0644 systemd/cf-panel-lite-worker.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now cf-panel-lite-web.service cf-panel-lite-worker.timer
echo "CF Panel Lite instalado em http://127.0.0.1:8095"
echo "Acesse por túnel SSH (veja README.md). Nenhum LB está habilitado automaticamente."
