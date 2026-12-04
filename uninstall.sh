#!/usr/bin/env bash
set -euo pipefail
if [[ $EUID -ne 0 ]]; then echo "Run with: sudo $0"; exit 1; fi
systemctl disable --now linux-security-logger.service 2>/dev/null || true
rm -f /etc/systemd/system/linux-security-logger.service
systemctl daemon-reload
rm -rf /opt/linux-security-logger
echo "Removed service and program. Logs in /var/log/linux-security-logger were preserved."
