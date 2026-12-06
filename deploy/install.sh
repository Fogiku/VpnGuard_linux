#!/bin/sh
# Установка VpnGuard на Ubuntu Server LTS. На настоящей системе этот сценарий ещё НЕ проверялся —
# сначала запускайте его в виртуальной машине (см. README, раздел «Как перейти без риска»).
set -eu
[ "$(id -u)" = 0 ] || { echo "Запустите от root: sudo sh install.sh"; exit 1; }
cd "$(dirname "$0")/.."
apt-get update
apt-get install -y --no-install-recommends wireguard-tools nftables iproute2 iputils-ping \
  ca-certificates curl python3 procps util-linux conntrack
install -m 755 bin/vpnguard /usr/local/bin/vpnguard
install -d -m 700 /var/lib/vpnguard /etc/vpnguard
install -m 644 deploy/vpnguard.service deploy/vpnguard-nfqws2.service deploy/vpnguard-ingress-guard.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now vpnguard-ingress-guard
printf 'net.ipv4.ip_forward=1\n' > /etc/sysctl.d/90-vpnguard.conf
sysctl --system >/dev/null
systemctl enable --now vpnguard
echo "Готово. Веб-интерфейс: http://127.0.0.1:8765/ через SSH-туннель (см. deploy/README.md)  Пароль для входа из сети: значение web.token в /var/lib/vpnguard/config.json"
echo "Необязательные компоненты: MeduzaVPN, AmneziaWG, zapret2, olcRTC, nDPI и Ollama."
