# Linux Security Logger

A small, self-contained Linux security event logger. It watches the system journal and writes selected security-relevant events as newline-delimited JSON (JSONL), with log rotation.

## Captured event types

- Failed SSH authentication (`ssh_login_failed`, high)
- Successful SSH authentication (`ssh_login_success`, medium)
- Sudo command/authentication activity (`sudo_activity`, medium)
- Local account/group changes (`account_change`, high)
- Common firewall deny/drop messages (`firewall_activity`, low)

This is a lightweight event logger, **not** an intrusion detection system, antivirus, audit framework, or SIEM. It only records messages matching its patterns. Exact coverage depends on the distribution, logging configuration, and installed services.

## Tools and technologies

- **Python 3** — event parsing, classification, JSON serialization
- **systemd / systemd-journald / journalctl** — service supervision and event source
- **JSON Lines** — structured event output
- **RotatingFileHandler** — bounded log files and automatic rotation
- **Bash** — installation and removal scripts
- **unittest** — basic classifier tests

No third-party Python packages are required.

## Requirements

- Linux with systemd and `journalctl`
- Python 3.8+
- Root privileges for installation
- Journald must contain the events you want to collect

Debian/Ubuntu systems without usable journald data can use `/var/log/auth.log` manually. On other distributions, auth logs may be in `/var/log/secure`.

## Install

Extract the ZIP, then:

```bash
cd linux-security-logger
sudo ./install.sh
```

The installer copies the program to `/opt/linux-security-logger`, installs a systemd unit, and starts it.

## Verify and view logs

```bash
sudo systemctl status linux-security-logger
sudo journalctl -u linux-security-logger -f
sudo tail -f /var/log/linux-security-logger/events.jsonl
```

Each output line is a separate JSON object. Example:

```json
{"timestamp":"2026-01-01T10:00:00+00:00","hostname":"host1","source":"journald","event":"ssh_login_failed","severity":"high","message":"Failed password for invalid user test from 192.0.2.10"}
```

## Run manually

```bash
sudo python3 src/security_logger.py --source journald --output ./events.jsonl
```

For an auth-log-only system:

```bash
sudo python3 src/security_logger.py --source authlog --auth-log /var/log/auth.log --output ./events.jsonl
```

The auth-log reader starts at the end of the file and records new lines only.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Uninstall

```bash
sudo ./uninstall.sh
```

The uninstall script preserves `/var/log/linux-security-logger` so collected logs are not deleted.

## Security notes and limitations

- The service runs as root to read the system journal and write under `/var/log`; the unit applies systemd hardening (`NoNewPrivileges`, `ProtectSystem`, `ProtectHome`, private `/tmp`, and a restricted writable path).
- Review the patterns before relying on this for monitoring. Messages and formats differ between Linux distributions and software versions.
- Logs may contain usernames, IP addresses, hostnames, or command details. Protect and retain them according to your organization's policy.
- For stronger monitoring, consider Linux Audit (`auditd`), file-integrity monitoring, centralized log forwarding, alerting, and tested retention policies.
