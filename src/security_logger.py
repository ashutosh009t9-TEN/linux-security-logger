#!/usr/bin/env python3
"""Small defensive Linux security event logger. Reads journald JSON or auth log."""
from __future__ import annotations
import argparse
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import re
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

PATTERNS = [
    ("ssh_login_failed", re.compile(r"failed password|authentication failure|invalid user", re.I), "high"),
    ("ssh_login_success", re.compile(r"accepted (password|publickey)", re.I), "medium"),
    ("sudo_activity", re.compile(r"\bsudo\b.*(COMMAND=|authentication)", re.I), "medium"),
    ("account_change", re.compile(r"\b(useradd|usermod|userdel|groupadd|passwd)\b", re.I), "high"),
    ("firewall_activity", re.compile(r"\b(UFW BLOCK|DROP IN=|REJECT)\b", re.I), "low"),
]

def classify(message: str):
    for event_type, pattern, severity in PATTERNS:
        if pattern.search(message):
            return event_type, severity
    return None

def make_logger(path: Path, max_bytes: int, backups: int):
    path.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("linux-security-logger")
    logger.setLevel(logging.INFO)
    handler = RotatingFileHandler(path, maxBytes=max_bytes, backupCount=backups)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    return logger

def emit(logger, source: str, message: str, timestamp=None, hostname=None):
    match = classify(message)
    if not match:
        return False
    event_type, severity = match
    event = {
        "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
        "hostname": hostname or os.uname().nodename,
        "source": source,
        "event": event_type,
        "severity": severity,
        "message": message[:2000],
    }
    logger.info(json.dumps(event, ensure_ascii=False))
    return True

def journal_stream(logger):
    cmd = ["journalctl", "--follow", "--output=json", "--no-pager"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            try:
                item = json.loads(line)
                msg = item.get("MESSAGE", "")
                if isinstance(msg, list):
                    msg = bytes(msg).decode("utf-8", "replace")
                ts = item.get("__REALTIME_TIMESTAMP")
                timestamp = None
                if ts:
                    timestamp = datetime.fromtimestamp(int(ts) / 1_000_000, timezone.utc).isoformat()
                emit(logger, "journald", str(msg), timestamp, item.get("_HOSTNAME"))
            except (ValueError, TypeError, json.JSONDecodeError):
                continue
    finally:
        proc.terminate()
        proc.wait(timeout=3)

def authlog_stream(logger, path: Path):
    # Start at EOF to avoid reprocessing historical records.
    with path.open("r", encoding="utf-8", errors="replace") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.25)
                continue
            emit(logger, str(path), line.rstrip())

def main():
    parser = argparse.ArgumentParser(description="Log selected Linux security events as JSON Lines.")
    parser.add_argument("--output", default="/var/log/linux-security-logger/events.jsonl")
    parser.add_argument("--source", choices=("auto", "journald", "authlog"), default="auto")
    parser.add_argument("--auth-log", default="/var/log/auth.log")
    parser.add_argument("--max-bytes", type=int, default=5_000_000)
    parser.add_argument("--backups", type=int, default=5)
    args = parser.parse_args()
    logger = make_logger(Path(args.output), args.max_bytes, args.backups)
    logging.getLogger().handlers.clear()
    print(f"Linux Security Logger running; output: {args.output}", flush=True)
    while True:
        try:
            if args.source in ("auto", "journald") and shutil_which("journalctl"):
                journal_stream(logger)
            elif args.source == "journald":
                raise RuntimeError("journalctl not found")
            else:
                auth_path = Path(args.auth_log)
                if not auth_path.exists():
                    raise RuntimeError(f"auth log not found: {auth_path}")
                authlog_stream(logger, auth_path)
        except KeyboardInterrupt:
            break
        except Exception as exc:
            print(f"source error: {exc}; retrying in 5s", file=sys.stderr, flush=True)
            if args.source == "auto" and Path(args.auth_log).exists():
                try:
                    authlog_stream(logger, Path(args.auth_log))
                except KeyboardInterrupt:
                    break
                except Exception as fallback_exc:
                    print(f"auth log fallback error: {fallback_exc}", file=sys.stderr)
            time.sleep(5)

def shutil_which(name):
    from shutil import which
    return which(name)

if __name__ == "__main__":
    main()
