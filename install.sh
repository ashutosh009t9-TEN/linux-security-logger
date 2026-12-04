#!/usr/bin/env bash
set -euo pipefail
if [[ $EUID -ne 0 ]]; then echo "Run with: sudo $0"; exit 1; fi
BASE="/opt/linux-security-logger"
LOGDIR="/var/log/linux-security-logger"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
install -d -m 0750 "$BASE" "$LOGDIR"
install -m 0750 "$SCRIPT_DIR/src/security_logger.py" "$BASE/security_logger.py"
install -m 0644 "$SCRIPT_DIR/systemd/linux-security-logger.service" /etc/systemd/system/linux-security-logger.service
systemctl daemon-reload
systemctl enable --now linux-security-logger.service
echo "Installed and started."
echo "Events: $LOGDIR/events.jsonl"
echo "Status: sudo systemctl status linux-security-logger"
