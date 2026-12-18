#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

port=9000
direct=0
allowed=""
usage() {
    cat <<'HELP'
CF Panel Lite — instalador isolado (Ubuntu 22.04/24.04)
  bash install.sh                       # acesso privado em 127.0.0.1:9000
  bash install.sh --direct              # acesso direto IP:9000; solicita IP autorizado
  bash install.sh --direct --allow-from IP_DO_CLIENTE
  bash install.sh --port 9001           # porta alternativa livre
--allow-from aceita IP ou CIDR, ou uma lista separada por vírgulas.
Acesso HTTP direto deve ficar em rede confiável/VPN. Não altera firewall nem Nginx.
HELP
}
while (($#)); do
    case "$1" in
        --help|-h) usage; exit 0 ;;
        --direct) direct=1; shift ;;
        --port) [[ $# -ge 2 ]] || { usage; exit 1; }; port=$2; shift 2 ;;
        --allow-from) [[ $# -ge 2 ]] || { usage; exit 1; }; allowed=$2; shift 2 ;;
        *) echo "Opção desconhecida: $1"; usage; exit 1 ;;
    esac
done
[[ "$port" =~ ^[0-9]{1,5}$ ]] || { echo "Porta inválida."; exit 1; }
port=$((10#$port))
if ((port<1024 || port>65535 || port==8080)); then
    echo "Porta inválida ou reservada para o proxy. Use 9000 ou outra porta livre acima de 1023, exceto 8080."
    exit 1
fi
[[ $EUID == 0 ]] || { echo "Execute como root."; exit 1; }
[[ "$(pwd -P)" == /opt/cf-panel-lite ]] || { echo "Clone em /opt/cf-panel-lite antes de instalar."; exit 1; }
command -v ss >/dev/null || { echo "Comando ss indisponível (pacote iproute2). Instale-o antes."; exit 1; }
command -v /usr/bin/python3 >/dev/null || { echo "Instale python3 antes."; exit 1; }
# Fail before packages or services are changed if any listener occupies this port.
listeners=$(ss -H -ltn "sport = :$port")
if [[ -n "$listeners" ]]; then
    echo "Porta $port ocupada. Nenhum serviço foi alterado:"
    ss -ltnp "sport = :$port"
    exit 1
fi
if systemctl is-active --quiet cf-panel-lite-web.service; then
    echo "Lite já em execução. Use update.sh para atualizar, sem reinstalar."
    exit 1
fi
host=127.0.0.1
if ((direct)); then
    host=0.0.0.0
    echo "Acesso direto HTTP: utilize apenas rede confiável/VPN. HTTP não criptografa senha nem tokens."
    if [[ -z "$allowed" ]]; then
        read -r -p "IP ou rede CIDR autorizada a acessar o painel (não o IP da VPS): " allowed
    fi
    [[ -n "$allowed" ]] || { echo "Acesso direto exige IP autorizado."; exit 1; }
    # Validate and canonicalize. Disallow unrestricted Internet allowlists.
    allowed=$(/usr/bin/python3 - "$allowed" <<'PY'
import ipaddress
import sys
try:
    networks=[ipaddress.ip_network(x.strip(),strict=False) for x in sys.argv[1].split(",")]
    if not networks or len(networks)>20 or any(x.prefixlen==0 for x in networks):
        raise ValueError("rede irrestrita ou quantidade inválida")
    print(",".join(map(str,networks)))
except ValueError:
    sys.exit("Lista de IPs/CIDRs inválida. Use um IP específico ou rede confiável.")
PY
)
elif [[ -n "$allowed" ]]; then
    echo "--allow-from requer --direct."; exit 1
fi
config=$(mktemp)
trap 'rm -f "$config"' EXIT
printf 'CF_LITE_BIND=%s:%s\nCF_LITE_ALLOWED_CLIENTS=%s\nCF_LITE_SECURE_COOKIE=0\n' "$host" "$port" "$allowed" > "$config"
# Never silently overwrite a manually configured endpoint, including HTTPS.
if [[ -f /etc/cf-panel-lite.env ]] && ! cmp -s "$config" /etc/cf-panel-lite.env; then
    echo "Já existe /etc/cf-panel-lite.env com outra configuração. Preserve/revise o arquivo antes de reinstalar."
    exit 1
fi

apt-get update
NEEDRESTART_MODE=l DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --no-upgrade python3 python3-pymysql python3-cryptography gunicorn git ca-certificates
# No Nginx/PHP/MySQL/firewall service or configuration is touched.
id cfpanellite >/dev/null 2>&1 || useradd --system --home-dir /var/lib/cf-panel-lite --shell /usr/sbin/nologin cfpanellite
install -d -m 0700 -o cfpanellite -g cfpanellite /var/lib/cf-panel-lite
/usr/bin/python3 -m unittest discover -s tests -v
runuser -u cfpanellite -- /usr/bin/python3 manage.py init
if ! runuser -u cfpanellite -- /usr/bin/python3 -c 'import contextlib,core; c=core.db(); assert core.meta(c,"admin_hash")' >/dev/null 2>&1; then
    runuser -u cfpanellite -- /usr/bin/python3 manage.py password
fi
install -m 0600 "$config" /etc/cf-panel-lite.env
install -m 0644 systemd/cf-panel-lite-web.service /etc/systemd/system/
install -m 0644 systemd/cf-panel-lite-worker.service /etc/systemd/system/
install -m 0644 systemd/cf-panel-lite-worker.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now cf-panel-lite-web.service
ready=0
for _ in $(seq 1 15); do
    if systemctl is-active --quiet cf-panel-lite-web.service && /usr/bin/python3 -c 'import socket,sys; socket.create_connection(("127.0.0.1",int(sys.argv[1])),1).close()' "$port" 2>/dev/null; then
        ready=1; break
    fi
    sleep 1
done
if (( !ready )); then
    echo "Lite web não iniciou. A fila DNS não será habilitada."
    journalctl -u cf-panel-lite-web.service -n 30 --no-pager
    exit 1
fi
systemctl enable --now cf-panel-lite-worker.timer
if ((direct)); then
    echo "CF Panel Lite disponível em http://IP_DA_VPS:$port"
    echo "Clientes autorizados: $allowed"
    echo "Se o firewall bloquear, autorize somente a rede/IP desejado nessa porta. Nenhuma regra foi alterada."
else
    echo "CF Panel Lite disponível em http://127.0.0.1:$port"
    echo "No seu computador: ssh -N -L $port:127.0.0.1:$port root@IP_DA_VPS"
fi
echo "Nenhum LB está habilitado automaticamente. Proxy existente preservado."
