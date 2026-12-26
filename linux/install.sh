#!/bin/sh
# sudo ./install.sh             install and start
# sudo ./install.sh uninstall   stop and remove
set -e
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "Run with sudo."; exit 1; }

if [ "$1" = uninstall ]; then
    systemctl disable --now dpi-bypass || true
    rm -rf /etc/systemd/system/dpi-bypass.service /usr/local/lib/dpi-bypass
    systemctl daemon-reload
    echo "Removed."
    exit
fi

for cmd in python3 nft systemctl; do
    command -v $cmd >/dev/null || { echo "Missing: $cmd"; exit 1; }
done
python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' || { echo "Needs Python 3.9 or newer."; exit 1; }
install -Dm644 dpi-bypass.py /usr/local/lib/dpi-bypass/dpi-bypass.py
install -Dm644 dpi-bypass.service /etc/systemd/system/dpi-bypass.service
systemctl daemon-reload
systemctl enable dpi-bypass
systemctl restart dpi-bypass
systemctl --no-pager --lines=5 status dpi-bypass
