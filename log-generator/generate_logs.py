#!/usr/bin/env python3
"""
SOC Log Generator — Realistic Security Event Simulator
=======================================================
Generates continuous streams of:
  • Apache/Nginx access logs  (normal + attack patterns)
  • SSH auth logs             (success / brute-force)
  • Firewall logs             (allow / drop / port scans)
  • Application JSON logs     (normal + error events)

Usage:
    python generate_logs.py [--rate EVENTS_PER_SEC] [--outdir ./logs]
"""

import os
import random
import time
import json
import argparse
import threading
from datetime import datetime, timezone
from pathlib import Path


# ── Realistic data pools ──────────────────────────────────────────────────────

LEGITIMATE_IPS = [
    "192.168.1.10", "192.168.1.25", "10.0.0.5", "172.16.0.20",
    "203.0.113.42",  "198.51.100.7", "203.0.113.1",
]
ATTACKER_IPS = [
    "185.220.101.3", "45.33.32.156", "198.199.67.22", "46.101.240.35",
    "194.165.16.4",  "91.108.4.100", "77.88.21.4",    "180.76.15.150",
    "159.203.8.141", "209.141.62.30",
]
ALL_IPS = LEGITIMATE_IPS + ATTACKER_IPS

HTTP_METHODS = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"]
ENDPOINTS = [
    "/", "/index.html", "/login", "/api/v1/users", "/api/v1/data",
    "/admin", "/dashboard", "/static/main.js", "/static/style.css",
    "/.env", "/wp-admin/", "/phpmyadmin/", "/.git/config",
    "/api/v1/token", "/logout", "/register",
    "/etc/passwd", "/../../../etc/shadow",                # path traversal
    "/api/v1/exec?cmd=id",                               # command injection
]
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15",
    "curl/7.88.1",
    "python-requests/2.31.0",
    "Nikto/2.1.6",          # vulnerability scanner
    "sqlmap/1.7.9",          # SQL injection tool
    "masscan/1.3.2",         # port scanner
    "Go-http-client/1.1",
]
USERNAMES = ["root", "admin", "ubuntu", "ec2-user", "user1", "test", "deploy", "git"]
SSH_PORTS  = [22, 2222, 2200]
PROTOS     = ["TCP", "UDP", "ICMP"]
SERVICES   = ["auth-service", "api-gateway", "payment-svc", "user-svc", "notification-svc"]


# ── Helpers ───────────────────────────────────────────────────────────────────

def now_syslog() -> str:
    return datetime.now().strftime("%b %d %H:%M:%S").replace("  ", " ")

def now_apache() -> str:
    dt = datetime.now(timezone.utc)
    return dt.strftime("%d/%b/%Y:%H:%M:%S +0000")

def random_ip(attacker_bias: float = 0.3) -> str:
    return random.choice(ATTACKER_IPS if random.random() < attacker_bias
                         else LEGITIMATE_IPS)

def weighted_status() -> int:
    return random.choices(
        [200, 201, 204, 301, 302, 400, 401, 403, 404, 500, 502, 503],
        weights=[40,  5,   5,   5,   5,   5,   5,   3,   15,  5,   3,   4],
    )[0]


# ── Log generators ────────────────────────────────────────────────────────────

class AccessLogGenerator:
    """Generates Apache Combined Log Format entries."""

    def __init__(self, outfile: Path):
        self.outfile = outfile

    def _line(self) -> str:
        ip     = random_ip()
        ts     = now_apache()
        method = random.choice(HTTP_METHODS)
        ep     = random.choice(ENDPOINTS)
        proto  = "HTTP/1.1"
        status = weighted_status()
        size   = random.randint(200, 50000)
        ref    = '"-"'
        ua     = random.choice(USER_AGENTS)
        return f'{ip} - - [{ts}] "{method} {ep} {proto}" {status} {size} {ref} "{ua}"'

    def generate(self, stop_event: threading.Event, rate: float):
        self.outfile.parent.mkdir(parents=True, exist_ok=True)
        with self.outfile.open("a") as fh:
            while not stop_event.is_set():
                fh.write(self._line() + "\n")
                fh.flush()
                time.sleep(1 / rate)


class AuthLogGenerator:
    """Generates SSH / sudo auth log entries."""

    ACTIONS = [
        ("Failed password",   "ssh_failure",  0.45),
        ("Accepted password", "ssh_success",  0.25),
        ("Invalid user",      "invalid_user", 0.20),
        ("Disconnected",      "disconnect",   0.10),
    ]

    def __init__(self, outfile: Path):
        self.outfile = outfile

    def _ssh_line(self) -> str:
        ts     = now_syslog()
        host   = random.choice(["web01", "db02", "app03", "bastion"])
        pid    = random.randint(10000, 99999)
        action, _, _ = random.choices(
            self.ACTIONS,
            weights=[a[2] for a in self.ACTIONS],
        )[0]
        user   = random.choice(USERNAMES)
        ip     = random_ip(attacker_bias=0.5)
        port   = random.choice(SSH_PORTS)
        return (f"{ts} {host} sshd[{pid}]: {action} for "
                f"{'invalid user ' if action == 'Invalid user' else ''}"
                f"{user} from {ip} port {port} ssh2")

    def _sudo_line(self) -> str:
        ts   = now_syslog()
        host = random.choice(["web01", "db02", "app03"])
        pid  = random.randint(10000, 99999)
        user = random.choice(USERNAMES)
        cmd  = random.choice(["apt upgrade", "systemctl restart nginx",
                               "cat /etc/shadow", "chmod 777 /etc/passwd"])
        return f"{ts} {host} sudo: {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND={cmd}"

    def generate(self, stop_event: threading.Event, rate: float):
        self.outfile.parent.mkdir(parents=True, exist_ok=True)
        with self.outfile.open("a") as fh:
            while not stop_event.is_set():
                line = self._ssh_line() if random.random() > 0.15 else self._sudo_line()
                fh.write(line + "\n")
                fh.flush()
                time.sleep(1 / rate)


class FirewallLogGenerator:
    """Generates iptables-style firewall log entries."""

    def __init__(self, outfile: Path):
        self.outfile = outfile

    def _line(self) -> str:
        ts       = now_syslog()
        host     = "fw01"
        uptime   = round(random.uniform(1000, 9999), 6)
        action   = random.choices(["ACCEPT", "DROP", "REJECT"],
                                  weights=[0.55, 0.35, 0.10])[0]
        in_if    = random.choice(["eth0", "eth1", "ens3"])
        out_if   = "lo" if action == "ACCEPT" else ""
        src      = random_ip(attacker_bias=0.4)
        dst      = random.choice(["10.0.0.1", "172.16.0.1", "192.168.1.1"])
        proto    = random.choice(PROTOS)
        src_port = random.randint(1024, 65535)
        dst_port = random.choice([22, 80, 443, 3306, 5432, 6379, 8080, 8443, 9200])
        return (f"{ts} {host} kernel: [{uptime}] {action} "
                f"IN={in_if} OUT={out_if} SRC={src} DST={dst} "
                f"PROTO={proto} SPT={src_port} DPT={dst_port}")

    def generate(self, stop_event: threading.Event, rate: float):
        self.outfile.parent.mkdir(parents=True, exist_ok=True)
        with self.outfile.open("a") as fh:
            while not stop_event.is_set():
                fh.write(self._line() + "\n")
                fh.flush()
                time.sleep(1 / rate)


class AppLogGenerator:
    """Generates structured JSON application logs."""

    LEVELS    = ["INFO", "INFO", "INFO", "WARNING", "ERROR", "CRITICAL"]
    LEVEL_W   = [0.50,   0.15,   0.10,   0.15,      0.08,    0.02]
    MESSAGES  = {
        "INFO":     ["User logged in successfully", "Request processed",
                     "Cache refreshed", "Scheduled job completed",
                     "Health check passed"],
        "WARNING":  ["High memory usage detected", "Slow DB query > 500ms",
                     "Rate limit approaching", "Deprecated API called"],
        "ERROR":    ["Database connection timeout", "Payment processing failed",
                     "JWT token validation error", "Upstream service unreachable",
                     "Null pointer exception in handler"],
        "CRITICAL": ["SEGFAULT in worker process", "Disk space critically low",
                     "Root access attempt detected", "Data corruption detected"],
    }

    def __init__(self, outfile: Path):
        self.outfile = outfile

    def _event(self) -> dict:
        level   = random.choices(self.LEVELS, weights=self.LEVEL_W)[0]
        service = random.choice(SERVICES)
        msg     = random.choice(self.MESSAGES[level])
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level":     level,
            "service":   service,
            "message":   msg,
            "user_id":   random.randint(1000, 9999),
            "request_id": f"req-{random.randint(100000, 999999)}",
            "latency_ms": random.randint(5, 2000),
            "env":        "production",
        }

    def generate(self, stop_event: threading.Event, rate: float):
        self.outfile.parent.mkdir(parents=True, exist_ok=True)
        with self.outfile.open("a") as fh:
            while not stop_event.is_set():
                fh.write(json.dumps(self._event()) + "\n")
                fh.flush()
                time.sleep(1 / rate)


# ── Burst attack simulator ────────────────────────────────────────────────────

def brute_force_burst(auth_file: Path):
    """Simulate a 30-second SSH brute-force burst from one attacker IP."""
    attacker = random.choice(ATTACKER_IPS)
    target   = random.choice(USERNAMES)
    print(f"[!] BURST: SSH brute-force from {attacker} targeting '{target}'")
    with auth_file.open("a") as fh:
        for _ in range(random.randint(50, 200)):
            ts  = now_syslog()
            pid = random.randint(10000, 99999)
            fh.write(
                f"{ts} bastion sshd[{pid}]: Failed password for {target} "
                f"from {attacker} port {random.randint(1024,65535)} ssh2\n"
            )
            fh.flush()
            time.sleep(0.15)


def port_scan_burst(fw_file: Path):
    """Simulate a port scan (sequential DST ports from single SRC)."""
    attacker = random.choice(ATTACKER_IPS)
    dst      = "10.0.0.1"
    print(f"[!] BURST: Port scan from {attacker} against {dst}")
    with fw_file.open("a") as fh:
        for dst_port in range(1, random.randint(100, 1024)):
            ts     = now_syslog()
            uptime = round(random.uniform(1000, 9999), 6)
            src_port = random.randint(40000, 65535)
            fh.write(
                f"{ts} fw01 kernel: [{uptime}] DROP IN=eth0 OUT= "
                f"SRC={attacker} DST={dst} PROTO=TCP "
                f"SPT={src_port} DPT={dst_port}\n"
            )
            fh.flush()
            time.sleep(0.02)


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="SOC Log Generator")
    parser.add_argument("--rate",   type=float, default=2.0, help="Events/sec per stream")
    parser.add_argument("--outdir", type=str,   default="./logs", help="Log output directory")
    args = parser.parse_args()

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    stop_event = threading.Event()

    generators = [
        AccessLogGenerator(outdir / "access.log"),
        AuthLogGenerator(  outdir / "auth.log"),
        FirewallLogGenerator(outdir / "firewall.log"),
        AppLogGenerator(   outdir / "app.log"),
    ]

    threads = []
    for gen in generators:
        t = threading.Thread(
            target=gen.generate,
            args=(stop_event, args.rate),
            daemon=True,
        )
        t.start()
        threads.append(t)
        print(f"[+] Started {gen.__class__.__name__}")

    print(f"\n[*] Generating {args.rate} events/sec per stream → {outdir}")
    print("[*] Press Ctrl+C to stop\n")

    burst_countdown = 0
    try:
        while True:
            time.sleep(5)
            burst_countdown += 5
            if burst_countdown >= 60:           # attack burst every ~60 s
                burst_countdown = 0
                burst_type = random.choice(["brute_force", "port_scan"])
                if burst_type == "brute_force":
                    threading.Thread(
                        target=brute_force_burst,
                        args=(outdir / "auth.log",),
                        daemon=True,
                    ).start()
                else:
                    threading.Thread(
                        target=port_scan_burst,
                        args=(outdir / "firewall.log",),
                        daemon=True,
                    ).start()
    except KeyboardInterrupt:
        print("\n[*] Stopping log generator…")
        stop_event.set()
        for t in threads:
            t.join(timeout=2)
        print("[*] Done.")


if __name__ == "__main__":
    main()
