#!/usr/bin/env python3
"""
GREY AREA TEAM (GAT) 1.0
Single-file defensive network inventory and auditing toolkit.

Features:
- GAT-PORTCHECK: single IPv4 target, common TCP port checks, JSON reports
- GAT-LANMAP: passive neighbor-table discovery and HTML network map
- GAT-VULNDB: local manually maintained vulnerability records
- Inventory correlation: exact product/version matches only
- Dashboard, scan history, rotating logs

Use only on systems and networks you own or are explicitly authorized to assess.
Standard library only. Python 3.13 compatible.

GAT is an independent project. It is not affiliated with, endorsed by, or
sponsored by the Nmap Project or any other network-scanning vendor. GAT does
not include, link to, or wrap any third-party scanning software.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import html
import ipaddress
import json
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
import platform
import re
import socket
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

APP_NAME = "GREY AREA TEAM"
VERSION = "1.0"

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
LOG_DIR = BASE_DIR / "logs"
RESULTS_DIR = BASE_DIR / "results"
REPORTS_DIR = RESULTS_DIR / "reports"
DB_PATH = DATA_DIR / "gat_security.db"
MAP_PATH = RESULTS_DIR / "network_map.html"

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-ALT",
}

scan_logger = logging.getLogger("gat.scan")
error_logger = logging.getLogger("gat.error")


def setup():
    for folder in (DATA_DIR, LOG_DIR, RESULTS_DIR, REPORTS_DIR):
        folder.mkdir(parents=True, exist_ok=True)

    scan_logger.setLevel(logging.INFO)
    error_logger.setLevel(logging.ERROR)
    scan_logger.propagate = False
    error_logger.propagate = False

    if not scan_logger.handlers:
        handler = RotatingFileHandler(
            LOG_DIR / "scan.log", maxBytes=1_000_000,
            backupCount=5, encoding="utf-8"
        )
        handler.setFormatter(logging.Formatter(
            "%(asctime)s | %(levelname)s | %(message)s"
        ))
        scan_logger.addHandler(handler)

    if not error_logger.handlers:
        handler = RotatingFileHandler(
            LOG_DIR / "error.log", maxBytes=1_000_000,
            backupCount=5, encoding="utf-8"
        )
        handler.setFormatter(logging.Formatter(
            "%(asctime)s | %(levelname)s | %(message)s"
        ))
        error_logger.addHandler(handler)

    init_database()


def log(message, level="info"):
    print(message)
    getattr(scan_logger, level.lower(), scan_logger.info)(message)


def log_error(context, exc):
    error_logger.exception("%s: %s", context, exc)
    scan_logger.error("%s: %s", context, exc)


def connect_db():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_database():
    with closing(connect_db()) as db, db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS devices (
                ip TEXT PRIMARY KEY,
                mac TEXT,
                hostname TEXT,
                last_seen TEXT NOT NULL,
                source TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_ip TEXT NOT NULL,
                started_at TEXT NOT NULL,
                duration_seconds REAL NOT NULL,
                open_ports_json TEXT NOT NULL,
                report_path TEXT
            );

            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cve TEXT NOT NULL,
                product TEXT NOT NULL,
                affected_version TEXT NOT NULL,
                severity TEXT NOT NULL,
                summary TEXT NOT NULL,
                reference_url TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS inventory (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_ip TEXT NOT NULL,
                product TEXT NOT NULL,
                version TEXT NOT NULL,
                added_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_ip TEXT NOT NULL,
                cve TEXT NOT NULL,
                product TEXT NOT NULL,
                installed_version TEXT NOT NULL,
                severity TEXT NOT NULL,
                summary TEXT NOT NULL,
                checked_at TEXT NOT NULL
            );
        """)

        # One-time migration: rename legacy source label from 1.0 pre-rebrand.
        db.execute(
            "UPDATE devices SET source='GAT-PORTCHECK' WHERE source='GAT-NMAP'"
        )


def validate_ipv4(value):
    try:
        address = ipaddress.ip_address(value.strip())
        if address.version != 4:
            raise ValueError("Only IPv4 addresses are supported.")
        return str(address)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Invalid IPv4 address: {exc}") from exc


def scan_port(host, port, timeout=0.8):
    """Return True if open, False if closed/refused, None if not determined."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        return sock.connect_ex((host, port)) == 0
    except OSError as exc:
        log_error(f"Port check {host}:{port}", exc)
        return None
    finally:
        sock.close()


def safe_reverse_dns(ip_text, timeout=0.6):
    def _lookup():
        try:
            return socket.gethostbyaddr(ip_text)[0]
        except (socket.herror, socket.gaierror, OSError):
            return None

    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(_lookup).result(timeout=timeout)
    except Exception:
        return None


def scan_ip(target_ip):
    target_ip = validate_ipv4(target_ip)
    print(f"\n[GAT-PORTCHECK] Scanning {target_ip}")
    print("Only common TCP ports are checked. This is not a full port scan.\n")

    started = time.time()
    open_ports = []
    uncertain_ports = []
    hostname = safe_reverse_dns(target_ip)

    for port, service in COMMON_PORTS.items():
        result = scan_port(target_ip, port)
        if result is True:
            open_ports.append({"port": port, "service": service, "state": "open"})
            log(f"[OPEN] {target_ip}:{port} ({service})")
        elif result is None:
            uncertain_ports.append(port)
            print(f"[?] {port}/{service}: check failed")
        else:
            print(f"[-] {port}/{service}: not open")

    duration = round(time.time() - started, 3)
    timestamp = datetime.now(timezone.utc).isoformat()

    report = {
        "tool": APP_NAME,
        "version": VERSION,
        "target": target_ip,
        "hostname": hostname,
        "started_at_utc": timestamp,
        "duration_seconds": duration,
        "ports_checked": len(COMMON_PORTS),
        "open_ports": open_ports,
        "undetermined_ports": uncertain_ports,
        "note": "A port not listed as open is not confirmed vulnerable or secure."
    }

    safe_ip = target_ip.replace(".", "_")
    report_path = REPORTS_DIR / f"scan_{safe_ip}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    try:
        report_path.write_text(json.dumps(report, indent=4), encoding="utf-8")
        with closing(connect_db()) as db, db:
            db.execute(
                """INSERT INTO scans
                   (target_ip, started_at, duration_seconds, open_ports_json, report_path)
                   VALUES (?, ?, ?, ?, ?)""",
                (target_ip, timestamp, duration, json.dumps(open_ports), str(report_path))
            )
            db.execute(
                """INSERT INTO devices (ip, mac, hostname, last_seen, source)
                   VALUES (?, NULL, ?, ?, 'GAT-PORTCHECK')
                   ON CONFLICT(ip) DO UPDATE SET
                     hostname=COALESCE(excluded.hostname, devices.hostname),
                     last_seen=excluded.last_seen,
                     source='GAT-PORTCHECK'""",
                (target_ip, hostname, timestamp)
            )
        log(f"[REPORT] Saved: {report_path}")
    except OSError as exc:
        log_error("Saving scan report", exc)
        report_path = None

    print(f"\nScan complete in {duration} seconds.")
    print(f"Open ports: {len(open_ports)}")
    return report


def discover_neighbors():
    """Read the local OS neighbor/ARP cache; does not actively probe the LAN."""
    system = platform.system().lower()
    command = ["arp", "-a"] if system in ("windows", "darwin") else ["ip", "neigh"]

    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=8, check=False
        )
        output = completed.stdout
        if completed.returncode != 0 and not output.strip():
            raise RuntimeError(completed.stderr.strip() or "Neighbor command returned no data.")
    except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
        log_error("Passive neighbor discovery", exc)
        print(f"[GAT-LANMAP] Could not read neighbor table: {exc}")
        return []

    found = {}
    ip_pattern = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
    mac_pattern = re.compile(r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}")

    for line in output.splitlines():
        ip_match = ip_pattern.search(line)
        if not ip_match:
            continue
        ip_text = ip_match.group(0)
        try:
            ip_value = ipaddress.ip_address(ip_text)
            if ip_value.version != 4:
                continue
        except ValueError:
            continue

        mac_match = mac_pattern.search(line)
        mac = mac_match.group(0).replace("-", ":").lower() if mac_match else None
        hostname = safe_reverse_dns(ip_text)

        found[ip_text] = {
            "ip": ip_text,
            "mac": mac,
            "hostname": hostname,
        }

    now = datetime.now(timezone.utc).isoformat()
    with closing(connect_db()) as db, db:
        for device in found.values():
            db.execute(
                """INSERT INTO devices (ip, mac, hostname, last_seen, source)
                   VALUES (?, ?, ?, ?, 'OS neighbor cache')
                   ON CONFLICT(ip) DO UPDATE SET
                     mac=COALESCE(excluded.mac, devices.mac),
                     hostname=COALESCE(excluded.hostname, devices.hostname),
                     last_seen=excluded.last_seen""",
                (device["ip"], device["mac"], device["hostname"], now)
            )

    log(f"[GAT-LANMAP] Found {len(found)} cached IPv4 neighbor(s).")
    return list(found.values())


def generate_map():
    with closing(connect_db()) as db:
        devices = db.execute(
            "SELECT ip, mac, hostname, last_seen, source FROM devices ORDER BY ip"
        ).fetchall()

    cards = []
    for device in devices:
        name = device["hostname"] or device["ip"]
        details = [
            f"IP: {device['ip']}",
            f"MAC: {device['mac'] or 'Not available'}",
            f"Source: {device['source']}",
            f"Last seen: {device['last_seen']}",
        ]
        cards.append(
            '<div class="device"><h3>' + html.escape(name) + '</h3><p>' +
            '<br>'.join(html.escape(item) for item in details) + '</p></div>'
        )

    body = "\n".join(cards) if cards else "<p>No devices recorded yet. Run IP Scanner or passive discovery.</p>"
    page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GAT Network Map</title>
<style>
body{{background:#10151d;color:#e8edf4;font-family:Arial,sans-serif;margin:0;padding:28px}}
h1{{color:#78d6c6}} .note{{color:#b7c2d0;max-width:850px;line-height:1.5}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:14px;margin-top:24px}}
.device{{background:#1b2633;border:1px solid #34465a;border-radius:10px;padding:16px;overflow-wrap:anywhere}}
.device h3{{margin-top:0;color:#91c8ff}} .device p{{line-height:1.6;color:#d4dde8}}
</style>
</head>
<body>
<h1>GREY AREA TEAM -- Network Map</h1>
<p class="note">Devices listed below were observed in the computer's neighbor/ARP cache or added by GAT scans.
Cards show recorded devices; connections between them are not inferred. This is not a physical network topology map.</p>
<div class="grid">{body}</div>
</body>
</html>"""

    MAP_PATH.write_text(page, encoding="utf-8")
    log(f"[GAT-LANMAP] Map saved: {MAP_PATH}")
    return MAP_PATH


def run_ip_scan_workflow():
    target = input("IPv4 address to scan: ").strip()
    try:
        target = validate_ipv4(target)
    except argparse.ArgumentTypeError as exc:
        print(f"[ERROR] {exc}")
        return

    confirm = input(
        f"Confirm you own or are authorized to assess {target}. Continue? (y/N): "
    ).strip().lower()
    if confirm != "y":
        print("Scan cancelled.")
        return

    scan_ip(target)
    print("\n[GAT-LANMAP] Updating passive network inventory...")
    discover_neighbors()
    map_file = generate_map()
    print(f"\nBoth tools have finished. Open this map in your browser:\n{map_file}")


def add_vulnerability():
    print("\n[GAT-VULNDB] Add a local vulnerability record")
    cve = input("CVE/reference ID (e.g. CVE-2025-12345): ").strip()
    product = input("Exact product name: ").strip()
    version = input("Affected version (exact version only): ").strip()
    severity = input("Severity (Critical/High/Medium/Low/Unknown): ").strip().title()
    summary = input("Short summary: ").strip()
    reference = input("Reference URL (optional): ").strip()

    if not all((cve, product, version, severity, summary)):
        print("Required fields cannot be blank.")
        return
    if severity not in ("Critical", "High", "Medium", "Low", "Unknown"):
        print("Invalid severity.")
        return

    with closing(connect_db()) as db, db:
        db.execute(
            """INSERT INTO vulnerabilities
               (cve, product, affected_version, severity, summary, reference_url, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (cve, product, version, severity, summary, reference,
             datetime.now(timezone.utc).isoformat())
        )
    log(f"[GAT-VULNDB] Added local record {cve}.")


def add_inventory():
    ip_text = input("Device IPv4 address: ").strip()
    try:
        ip_text = validate_ipv4(ip_text)
    except argparse.ArgumentTypeError as exc:
        print(f"[ERROR] {exc}")
        return
    product = input("Installed product/software name: ").strip()
    version = input("Installed version: ").strip()
    if not product or not version:
        print("Product and version are required.")
        return

    with closing(connect_db()) as db, db:
        db.execute(
            """INSERT INTO inventory (device_ip, product, version, added_at)
               VALUES (?, ?, ?, ?)""",
            (ip_text, product, version, datetime.now(timezone.utc).isoformat())
        )
    log(f"[INVENTORY] Added {product} {version} for {ip_text}.")


def audit_inventory():
    """Exact product and version comparison; results are leads, not proof of exploitability."""
    with closing(connect_db()) as db, db:
        inventory = db.execute("SELECT * FROM inventory").fetchall()
        vulnerabilities = db.execute("SELECT * FROM vulnerabilities").fetchall()
        db.execute("DELETE FROM findings")

        count = 0
        for item in inventory:
            for vuln in vulnerabilities:
                if (item["product"].casefold() == vuln["product"].casefold()
                        and item["version"].casefold() == vuln["affected_version"].casefold()):
                    db.execute(
                        """INSERT INTO findings
                           (device_ip, cve, product, installed_version, severity, summary, checked_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?)""",
                        (item["device_ip"], vuln["cve"], item["product"], item["version"],
                         vuln["severity"], vuln["summary"], datetime.now(timezone.utc).isoformat())
                    )
                    count += 1

    log(f"[GAT-VULNDB] Exact-match review complete: {count} potential finding(s).")
    print("Important: matches are leads for manual verification, not proof that a device is exploitable.")


def show_dashboard():
    with closing(connect_db()) as db:
        counts = {
            "Known devices": db.execute("SELECT COUNT(*) FROM devices").fetchone()[0],
            "Inventory entries": db.execute("SELECT COUNT(*) FROM inventory").fetchone()[0],
            "Local vulnerability records": db.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0],
            "Potential exact-match findings": db.execute("SELECT COUNT(*) FROM findings").fetchone()[0],
            "Recorded IP scans": db.execute("SELECT COUNT(*) FROM scans").fetchone()[0],
        }
        severity = db.execute(
            "SELECT severity, COUNT(*) AS total FROM findings GROUP BY severity"
        ).fetchall()
        recent = db.execute(
            "SELECT target_ip, started_at, duration_seconds FROM scans ORDER BY id DESC LIMIT 5"
        ).fetchall()

    print("\n" + "=" * 48)
    print(" GAT SECURITY DASHBOARD")
    print("=" * 48)
    for label, value in counts.items():
        print(f"{label:<34} {value}")
    print("\nPotential findings by severity:")
    if severity:
        for row in severity:
            print(f"  {row['severity']:<12} {row['total']}")
    else:
        print("  None recorded.")
    print("\nRecent scans:")
    if recent:
        for row in recent:
            print(f"  {row['target_ip']} | {row['started_at']} | {row['duration_seconds']} sec")
    else:
        print("  No scans yet.")


def show_history():
    with closing(connect_db()) as db:
        rows = db.execute(
            "SELECT id, target_ip, started_at, duration_seconds, report_path "
            "FROM scans ORDER BY id DESC LIMIT 25"
        ).fetchall()
    print("\n[GAT] Recent scan history")
    if not rows:
        print("No scan history yet.")
        return
    for row in rows:
        print(
            f"#{row['id']}  {row['target_ip']}  {row['started_at']}  "
            f"{row['duration_seconds']} sec\n    Report: {row['report_path']}"
        )


def show_vulnerabilities():
    with closing(connect_db()) as db:
        rows = db.execute(
            "SELECT cve, product, affected_version, severity, summary "
            "FROM vulnerabilities ORDER BY id DESC"
        ).fetchall()
    print("\n[GAT-VULNDB] Local vulnerability records")
    if not rows:
        print("No local records yet. Add records from a trusted source.")
        return
    for row in rows:
        print(f"\n{row['cve']} | {row['severity']}")
        print(f"  Product: {row['product']} {row['affected_version']}")
        print(f"  {row['summary']}")


def main_menu():
    while True:
        print(f"""
==================================================
 {APP_NAME} -- GAT {VERSION}
==================================================
[1] IP Scanner + automatic Network Map
[2] Network Map only (passive discovery)
[3] Add local vulnerability record
[4] Add software inventory entry
[5] Audit inventory against local vulnerability records
[6] Security Dashboard
[7] Scan History
[8] View local vulnerability records
[9] Exit
""")
        choice = input("GAT> ").strip()

        try:
            if choice == "1":
                run_ip_scan_workflow()
            elif choice == "2":
                discover_neighbors()
                path = generate_map()
                print(f"Map saved to: {path}")
            elif choice == "3":
                add_vulnerability()
            elif choice == "4":
                add_inventory()
            elif choice == "5":
                audit_inventory()
            elif choice == "6":
                show_dashboard()
            elif choice == "7":
                show_history()
            elif choice == "8":
                show_vulnerabilities()
            elif choice == "9":
                print("GAT shutting down. Stay on the defensive side.")
                break
            else:
                print("Choose a number from 1 to 9.")
        except KeyboardInterrupt:
            print("\nOperation cancelled.")
        except Exception as exc:
            log_error("Unexpected menu error", exc)
            print(f"[ERROR] {exc}")

        input("\nPress Enter to return to the menu...")


def main():
    parser = argparse.ArgumentParser(description=f"{APP_NAME} {VERSION}")
    parser.add_argument(
        "--ip",
        help="Scan one IPv4 address, then update the passive network map."
    )
    args = parser.parse_args()

    setup()
    if args.ip:
        try:
            target = validate_ipv4(args.ip)
        except argparse.ArgumentTypeError as exc:
            parser.error(str(exc))
        print("Use this only for a system you own or are authorized to assess.")
        approval = input(f"Confirm authorization for {target} (y/N): ").strip().lower()
        if approval == "y":
            scan_ip(target)
            discover_neighbors()
            print(f"Network map: {generate_map()}")
        else:
            print("Cancelled.")
        return

    main_menu()


if __name__ == "__main__":
    main()
