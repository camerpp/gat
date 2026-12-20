#!/usr/bin/env python3
"""
GREY AREA TEAM (GAT) 1.6
Single-file defensive network inventory and auditing toolkit.

Features:
- GAT-PORTCHECK: single IPv4 target, common TCP port checks, JSON reports
- GAT-LANMAP: passive neighbor-table discovery and HTML network map
- GAT-VULNDB: local manually maintained vulnerability records
- Inventory correlation: exact product/version matches only
- Dashboard, scan history, findings view/export, rotating logs

Use only on systems and networks you own or are explicitly authorized to assess.
Standard library only. Python 3.13 compatible.

GAT is an independent project. It is not affiliated with, endorsed by, or
sponsored by the Nmap Project or any other network-scanning vendor. GAT does
not include, link to, or wrap any third-party scanning software.

1.6 changes (patch over 1.5):
- FIX: connect_db() enables PRAGMA busy_timeout=10000 and PRAGMA
  journal_mode=WAL (with fallback on sqlite3.OperationalError) to reduce
  locking during concurrent local reads/writes.
- FIX: safe_reverse_dns() bounds concurrent in-flight daemon threads via
  _DNS_SEMAPHORE = threading.BoundedSemaphore(16), returning None when
  exhausted so repeated DNS timeouts cannot pile up threads indefinitely.
- FIX: clarified no_response wording in scan output, network map, dashboard,
  and scan history to state that all checked common ports were undetermined
  (DB column name and JSON key remain unchanged).

1.5 changes (bugfix patch over 1.4):
- FIX: generate_map() uses a unique NamedTemporaryFile instead of a fixed
  .tmp path to prevent collisions when concurrent runs update the map.
- FIX: scan and findings JSON filenames include microseconds to prevent
  overwrites within the same second.
- FIX: validate_ipv4() raises ValueError for general callers; argparse uses
  a dedicated argparse_ipv4() adapter.
- FIX: show_vulnerabilities() displays stored reference_url values;
  show_history() and show_dashboard() surface scans marked no_response.
- FIX: discover_neighbors() skips creating a ThreadPoolExecutor when no
  neighbor entries were found.
- FIX: parse_neighbor_lines() searches for MAC tokens after the matched IP.

1.4 changes (patch release over 1.3):
- FIX: `arp -a` / `ip neigh` output is decoded with errors="replace"; a
  localized Windows/macOS header with odd bytes used to raise an uncaught
  UnicodeDecodeError and abort discovery.
- FIX: an empty /proc/net/arp followed by a missing/failing `ip` command no
  longer prints a misleading "could not read neighbor table" error; it is
  treated as an empty table.
- FIX: reverse DNS worker catches every exception (e.g. UnicodeError on
  malformed PTR names) instead of dumping a thread traceback.
- FIX: a scan that got no answer at all is now recorded as such; the network
  map shows "no response" instead of the misleading "none found".
- FIX: scan duration uses a monotonic clock (immune to clock changes).
- FIX: malformed scan rows can no longer crash map generation.
- FIX: a malformed reference URL (e.g. "http://[abc") is rejected cleanly.
- FIX: --ip / --map / --audit are mutually exclusive (previously the extra
  flags were silently ignored).
- FIX: startup failures (unwritable folder, corrupt/locked DB) give a clear
  message and exit code 1 instead of a traceback.
- FIX: a failed map write no longer leaves a stale .tmp file behind.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import closing
from datetime import datetime, timezone
import errno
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
import tempfile
import threading
import time
from urllib.parse import urlparse

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

APP_NAME = "GREY AREA TEAM"
VERSION = "1.6"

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

SEVERITIES = ("Critical", "High", "Medium", "Low", "Unknown")
SEVERITY_ORDER_SQL = (
    "CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 "
    "WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END"
)

_DNS_SEMAPHORE = threading.BoundedSemaphore(16)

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
    logger_method = getattr(scan_logger, str(level).lower(), None)
    (logger_method or scan_logger.info)(message)


def log_error(context, exc):
    error_logger.exception("%s: %s", context, exc)
    scan_logger.error("%s: %s", context, exc)


def clean(text):
    """Trim and collapse internal whitespace (keeps original casing)."""
    return " ".join(str(text).split())


def norm(text):
    """Comparison form: collapsed whitespace + casefold."""
    return clean(text).casefold()


def connect_db():
    # timeout: wait for a locked database instead of failing immediately.
    connection = sqlite3.connect(DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout=10000")
    try:
        row = connection.execute("PRAGMA journal_mode=WAL").fetchone()
        mode = str(row[0]).lower() if row and row[0] is not None else "unknown"
        if mode != "wal":
            scan_logger.warning(
                "SQLite journal_mode remained %r (WAL not active)", mode
            )
    except sqlite3.OperationalError as exc:
        scan_logger.warning(
            "SQLite WAL mode unavailable (%s); using default journal mode", exc
        )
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
                report_path TEXT,
                no_response INTEGER NOT NULL DEFAULT 0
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

        # Migration (1.4): databases created by older versions lack the
        # scans.no_response column.
        scan_columns = {
            row["name"] for row in db.execute("PRAGMA table_info(scans)")
        }
        if "no_response" not in scan_columns:
            db.execute(
                "ALTER TABLE scans ADD COLUMN no_response "
                "INTEGER NOT NULL DEFAULT 0"
            )

        # One-time migration: rename legacy source label from pre-rebrand 1.0.
        db.execute(
            "UPDATE devices SET source='GAT-PORTCHECK' WHERE source='GAT-NMAP'"
        )

        # Deduplicate existing rows before adding unique indexes so 1.0 databases
        # upgrade cleanly. No-op on a fresh database.
        db.execute(
            "DELETE FROM inventory WHERE id NOT IN ("
            "  SELECT MIN(id) FROM inventory"
            "  GROUP BY device_ip, lower(product), lower(version)"
            ")"
        )
        db.execute(
            "DELETE FROM vulnerabilities WHERE id NOT IN ("
            "  SELECT MIN(id) FROM vulnerabilities"
            "  GROUP BY lower(cve), lower(product), lower(affected_version)"
            ")"
        )

        db.executescript("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_inventory_unique
            ON inventory(device_ip, product COLLATE NOCASE, version COLLATE NOCASE);

            CREATE UNIQUE INDEX IF NOT EXISTS idx_vuln_unique
            ON vulnerabilities(cve COLLATE NOCASE, product COLLATE NOCASE,
                               affected_version COLLATE NOCASE);
        """)


def validate_ipv4(value):
    address = ipaddress.ip_address(value.strip())
    if address.version != 4:
        raise ValueError("Only IPv4 addresses are supported.")
    if (address.is_unspecified or address.is_multicast
            or address == ipaddress.IPv4Address("255.255.255.255")):
        raise ValueError("Unspecified, multicast and broadcast addresses "
                         "are not valid scan targets.")
    return str(address)


def argparse_ipv4(value):
    try:
        return validate_ipv4(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Invalid IPv4 address: {exc}") from exc


def scan_port(host, port, timeout=0.8):
    """Return True (open), False (closed/refused), or None (filtered/undetermined)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        err = sock.connect_ex((host, port))
    except TimeoutError:
        # A timeout is a normal result for a filtered port, not an error.
        return None
    except OSError as exc:
        log_error(f"Port check {host}:{port}", exc)
        return None
    finally:
        sock.close()

    if err == 0:
        return True
    if err in (errno.ECONNREFUSED, errno.ECONNRESET):
        return False
    return None


def safe_reverse_dns(ip_text, timeout=0.6):
    """Reverse DNS with a hard wall-clock bound; bounded daemon threads."""
    if not _DNS_SEMAPHORE.acquire(blocking=False):
        return None

    result = [None]

    def _lookup():
        try:
            result[0] = socket.gethostbyaddr(ip_text)[0]
        except Exception:  # herror/gaierror/OSError, but also UnicodeError etc.
            result[0] = None
        finally:
            _DNS_SEMAPHORE.release()

    thread = threading.Thread(target=_lookup, daemon=True)
    try:
        thread.start()
    except RuntimeError:
        _DNS_SEMAPHORE.release()
        return None
    thread.join(timeout=timeout)
    return result[0] if not thread.is_alive() else None


def scan_ip(target_ip):
    target_ip = validate_ipv4(target_ip)
    print(f"\n[GAT-PORTCHECK] Scanning {target_ip}")
    print("Only common TCP ports are checked. This is not a full port scan.\n")

    started_dt = datetime.now(timezone.utc)
    started = time.monotonic()
    hostname = safe_reverse_dns(target_ip)

    ports = list(COMMON_PORTS.items())
    results = {}
    with ThreadPoolExecutor(max_workers=min(16, max(1, len(ports)))) as pool:
        futures = {
            pool.submit(scan_port, target_ip, port): port
            for port, _service in ports
        }
        for fut in as_completed(futures):
            port = futures[fut]
            try:
                results[port] = fut.result()
            except Exception as exc:
                log_error(f"Port check {target_ip}:{port}", exc)
                results[port] = None

    open_ports = []
    uncertain_ports = []
    for port, service in ports:
        result = results.get(port)
        if result is True:
            open_ports.append({"port": port, "service": service, "state": "open"})
            log(f"[OPEN] {target_ip}:{port} ({service})")
        elif result is None:
            uncertain_ports.append(port)
            print(f"[?] {port}/{service}: check failed or filtered")
        else:
            print(f"[-] {port}/{service}: not open")

    duration = round(time.monotonic() - started, 3)
    completed_dt = datetime.now(timezone.utc)

    # Every port undetermined: nothing answered (host down, or fully filtered).
    no_response = len(uncertain_ports) == len(ports)
    if no_response:
        print(
            "\n[!] No checked common port gave a definite answer "
            "(all undetermined: host may be offline, unreachable, "
            "or filtering traffic)."
        )

    report = {
        "tool": APP_NAME,
        "version": VERSION,
        "target": target_ip,
        "hostname": hostname,
        "started_at_utc": started_dt.isoformat(),
        "completed_at_utc": completed_dt.isoformat(),
        "duration_seconds": duration,
        "ports_checked": len(COMMON_PORTS),
        "open_ports": open_ports,
        "undetermined_ports": uncertain_ports,
        "no_response": no_response,
        "note": "A port not listed as open is not confirmed vulnerable or secure.",
    }

    safe_ip = target_ip.replace(".", "_")
    report_path = (
        REPORTS_DIR
        / f"scan_{safe_ip}_{started_dt.strftime('%Y%m%d_%H%M%S_%f')}.json"
    )
    try:
        report_path.write_text(
            json.dumps(report, indent=4, ensure_ascii=False),
            encoding="utf-8",
        )
        log(f"[REPORT] Saved: {report_path}")
    except OSError as exc:
        log_error("Saving scan report", exc)
        report_path = None

    # Record the scan in the database even if the report file could not be
    # written, and don't let a database error abort the workflow.
    try:
        with closing(connect_db()) as db, db:
            db.execute(
                """INSERT INTO scans
                   (target_ip, started_at, duration_seconds,
                    open_ports_json, report_path, no_response)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (target_ip, started_dt.isoformat(), duration,
                 json.dumps(open_ports),
                 str(report_path) if report_path else None,
                 1 if no_response else 0)
            )
            db.execute(
                """INSERT INTO devices (ip, mac, hostname, last_seen, source)
                   VALUES (?, NULL, ?, ?, 'GAT-PORTCHECK')
                   ON CONFLICT(ip) DO UPDATE SET
                     hostname=COALESCE(excluded.hostname, devices.hostname),
                     last_seen=excluded.last_seen,
                     source='GAT-PORTCHECK'""",
                (target_ip, hostname, completed_dt.isoformat())
            )
    except sqlite3.Error as exc:
        log_error("Recording scan in database", exc)

    print(f"\nScan complete in {duration} seconds.")
    print(f"Open ports: {len(open_ports)}")
    return report


_IP_PATTERN = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
# 1-2 hex digits per octet: macOS prints "0:1b:63:84:45:e6" without padding.
_MAC_PATTERN = re.compile(
    r"(?<![0-9a-fA-F:\-])(?:[0-9a-fA-F]{1,2}[:\-]){5}[0-9a-fA-F]{1,2}"
    r"(?![0-9a-fA-F:\-])"
)


def parse_neighbor_lines(lines):
    """Parse arp / ip neigh / /proc/net/arp text into {ip: mac}."""
    found = {}
    for line in lines:
        ip_match = _IP_PATTERN.search(line)
        if not ip_match:
            continue
        ip_text = ip_match.group(0)
        try:
            ip_value = ipaddress.IPv4Address(ip_text)
        except ValueError:
            continue
        # Skip broadcast, multicast, unspecified, loopback.
        if (ip_value.is_multicast
                or ip_value.is_unspecified
                or ip_value.is_loopback
                or ip_value == ipaddress.IPv4Address("255.255.255.255")):
            continue
        # Skip incomplete/failed entries (macOS/Windows/Linux formats).
        lower = line.lower()
        if "incomplete" in lower or "failed" in lower:
            continue

        mac_match = _MAC_PATTERN.search(line, pos=ip_match.end())
        if not mac_match:
            continue
        mac = ":".join(
            part.zfill(2) for part in re.split(r"[:\-]", mac_match.group(0))
        ).lower()
        # All-zero MAC (unresolved) or all-ff MAC (broadcast, e.g.
        # 192.168.1.255 in Windows arp -a) means: skip.
        if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            continue
        found[ip_text] = mac
    return found


def read_neighbor_output():
    """Return raw neighbor-table lines, or None if the table can't be read."""
    lines = []
    proc_readable = False

    # Linux: prefer /proc/net/arp (no subprocess, kernel-backed).
    proc_arp = Path("/proc/net/arp")
    if proc_arp.exists():
        try:
            content = proc_arp.read_text(encoding="utf-8", errors="replace")
            lines = content.splitlines()[1:]  # drop header row
            proc_readable = True
        except OSError as exc:
            log_error("Reading /proc/net/arp", exc)

    # Fall back to the command when /proc is missing, unreadable, or empty.
    if not lines:
        system = platform.system().lower()
        command = (
            ["arp", "-a"] if system in ("windows", "darwin")
            else ["ip", "neigh"]
        )
        try:
            # errors="replace": localized/OEM-codepage output must never raise
            # UnicodeDecodeError here.
            completed = subprocess.run(
                command, capture_output=True, text=True,
                encoding="utf-8", errors="replace",
                timeout=8, check=False
            )
            output = completed.stdout
            if completed.returncode != 0 and not output.strip():
                raise RuntimeError(
                    completed.stderr.strip() or "Neighbor command returned no data."
                )
            lines = output.splitlines()
        except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
            if proc_readable:
                # The kernel table was readable and simply empty; the command
                # fallback is best-effort, so treat this as "no neighbors".
                return []
            log_error("Passive neighbor discovery", exc)
            print(f"[GAT-LANMAP] Could not read neighbor table: {exc}")
            return None
    return lines


def discover_neighbors():
    """Read the local OS neighbor/ARP cache; does not actively probe the LAN."""
    lines = read_neighbor_output()
    if lines is None:
        return []

    entries = parse_neighbor_lines(lines)

    # Reverse DNS in parallel; each lookup is already wall-clock bounded.
    names = {}
    if entries:
        with ThreadPoolExecutor(max_workers=min(16, len(entries))) as pool:
            names = dict(zip(entries, pool.map(safe_reverse_dns, entries)))

    found = {
        ip: {"ip": ip, "mac": mac, "hostname": names.get(ip)}
        for ip, mac in entries.items()
    }

    now = datetime.now(timezone.utc).isoformat()
    try:
        with closing(connect_db()) as db, db:
            for device in found.values():
                db.execute(
                    """INSERT INTO devices (ip, mac, hostname, last_seen, source)
                       VALUES (?, ?, ?, ?, 'OS neighbor cache')
                       ON CONFLICT(ip) DO UPDATE SET
                         mac=COALESCE(excluded.mac, devices.mac),
                         hostname=COALESCE(excluded.hostname, devices.hostname),
                         last_seen=excluded.last_seen,
                         source=CASE
                           WHEN devices.source = 'GAT-PORTCHECK'
                             THEN 'GAT-PORTCHECK'
                           ELSE 'OS neighbor cache'
                         END""",
                    (device["ip"], device["mac"], device["hostname"], now)
                )
    except sqlite3.Error as exc:
        log_error("Saving neighbor devices", exc)

    log(f"[GAT-LANMAP] Found {len(found)} cached IPv4 neighbor(s).")
    return list(found.values())


def latest_open_ports():
    """{ip: 'port/service, ...'} from the most recent scan of each device."""
    summary = {}
    with closing(connect_db()) as db:
        rows = db.execute(
            "SELECT target_ip, open_ports_json, no_response FROM scans "
            "WHERE id IN (SELECT MAX(id) FROM scans GROUP BY target_ip)"
        ).fetchall()
    for row in rows:
        if row["no_response"]:
            summary[row["target_ip"]] = "all checked ports undetermined (filtered or offline)"
            continue
        try:
            ports = json.loads(row["open_ports_json"])
            text = ", ".join(f"{p['port']}/{p['service']}" for p in ports)
        except (TypeError, ValueError, KeyError):
            continue  # malformed row: skip it rather than crash map generation
        summary[row["target_ip"]] = text or "none found"
    return summary


def generate_map():
    with closing(connect_db()) as db:
        rows = db.execute(
            "SELECT ip, mac, hostname, last_seen, source FROM devices"
        ).fetchall()
    port_summary = latest_open_ports()

    def _sort_key(row):
        try:
            return (0, int(ipaddress.IPv4Address(row["ip"])), "")
        except ValueError:
            return (1, 0, row["ip"])

    devices = sorted(rows, key=_sort_key)
    generated_at = datetime.now(timezone.utc).isoformat()

    cards = []
    for device in devices:
        name = device["hostname"] or device["ip"]
        details = [
            f"IP: {device['ip']}",
            f"MAC: {device['mac'] or 'Not available'}",
            f"Source: {device['source']}",
            f"Last seen: {device['last_seen']}",
        ]
        if device["ip"] in port_summary:
            details.append(f"Open ports (last scan): {port_summary[device['ip']]}")
        cards.append(
            '<div class="device"><h3>' + html.escape(name) + '</h3><p>' +
            '<br>'.join(html.escape(item) for item in details) + '</p></div>'
        )

    body = (
        "\n".join(cards) if cards
        else "<p>No devices recorded yet. Run IP Scanner or passive discovery.</p>"
    )
    page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GAT Network Map</title>
<style>
body{{background:#10151d;color:#e8edf4;font-family:Arial,sans-serif;margin:0;padding:28px}}
h1{{color:#78d6c6}} .note{{color:#b7c2d0;max-width:850px;line-height:1.5}}
.meta{{color:#8a95a5;font-size:0.9em;margin-top:4px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:14px;margin-top:24px}}
.device{{background:#1b2633;border:1px solid #34465a;border-radius:10px;padding:16px;overflow-wrap:anywhere}}
.device h3{{margin-top:0;color:#91c8ff}} .device p{{line-height:1.6;color:#d4dde8}}
</style>
</head>
<body>
<h1>GREY AREA TEAM -- Network Map</h1>
<p class="note">Devices listed below were observed in the computer's neighbor/ARP cache or added by GAT scans.
Cards show recorded devices; connections between them are not inferred. This is not a physical network topology map.</p>
<p class="meta">Generated: {html.escape(generated_at)}</p>
<div class="grid">{body}</div>
</body>
</html>"""

    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=MAP_PATH.parent,
            prefix="network_map_", suffix=".tmp", delete=False
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(page)
        tmp_path.replace(MAP_PATH)
    except OSError:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise
    log(f"[GAT-LANMAP] Map saved: {MAP_PATH}")
    return MAP_PATH


def run_ip_scan_workflow():
    target = input("IPv4 address to scan: ").strip()
    try:
        target = validate_ipv4(target)
    except ValueError as exc:
        print(f"[ERROR] Invalid IPv4 address: {exc}")
        return

    confirm = input(
        f"Confirm you own or are authorized to assess {target}. Continue? (y/N): "
    ).strip().lower()
    if confirm not in ("y", "yes"):
        print("Scan cancelled.")
        return

    scan_ip(target)
    print("\n[GAT-LANMAP] Updating passive network inventory...")
    discover_neighbors()
    try:
        map_file = generate_map()
        print(f"\nBoth tools have finished. Open this map in your browser:\n{map_file}")
    except OSError as exc:
        log_error("Generating network map", exc)
        print(f"[ERROR] Could not write map: {exc}")


def add_vulnerability():
    print("\n[GAT-VULNDB] Add a local vulnerability record")
    cve = clean(input("CVE/reference ID (e.g. CVE-2025-12345): "))
    product = clean(input("Exact product name: "))
    version = clean(input("Affected version (exact version only): "))
    severity = clean(
        input("Severity (Critical/High/Medium/Low/Unknown): ")
    ).title()
    summary = clean(input("Short summary: "))
    reference = input("Reference URL (optional): ").strip()

    if not all((cve, product, version, severity, summary)):
        print("Required fields cannot be blank.")
        return
    if severity not in SEVERITIES:
        print("Invalid severity.")
        return
    if cve.lower().startswith("cve-"):
        cve = cve.upper()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
            print("CVE IDs look like CVE-2025-12345.")
            return
    if reference:
        try:
            parsed = urlparse(reference)
        except ValueError:  # e.g. "http://[abc" (invalid IPv6 literal)
            parsed = None
        if (parsed is None or parsed.scheme not in ("http", "https")
                or not parsed.netloc):
            print("Reference URL must be a valid http:// or https:// URL.")
            return

    with closing(connect_db()) as db, db:
        cursor = db.execute(
            """INSERT INTO vulnerabilities
               (cve, product, affected_version, severity, summary,
                reference_url, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT DO NOTHING""",
            (cve, product, version, severity, summary, reference or None,
             datetime.now(timezone.utc).isoformat())
        )
        added = cursor.rowcount > 0

    if added:
        log(f"[GAT-VULNDB] Added local record {cve}.")
    else:
        print(
            f"Record for {cve} / {product} {version} already exists "
            "(not duplicated)."
        )


def add_inventory():
    ip_text = input("Device IPv4 address: ").strip()
    try:
        ip_text = validate_ipv4(ip_text)
    except ValueError as exc:
        print(f"[ERROR] Invalid IPv4 address: {exc}")
        return
    product = clean(input("Installed product/software name: "))
    version = clean(input("Installed version: "))
    if not product or not version:
        print("Product and version are required.")
        return

    with closing(connect_db()) as db, db:
        cursor = db.execute(
            """INSERT INTO inventory (device_ip, product, version, added_at)
               VALUES (?, ?, ?, ?)
               ON CONFLICT DO NOTHING""",
            (ip_text, product, version, datetime.now(timezone.utc).isoformat())
        )
        added = cursor.rowcount > 0

    if added:
        log(f"[INVENTORY] Added {product} {version} for {ip_text}.")
    else:
        print(
            f"Inventory entry for {ip_text} / {product} {version} already "
            "exists (not duplicated)."
        )


def audit_inventory():
    """Exact product and version comparison; results are leads, not proof."""
    with closing(connect_db()) as db, db:
        inventory = db.execute("SELECT * FROM inventory").fetchall()
        vulnerabilities = db.execute("SELECT * FROM vulnerabilities").fetchall()
        db.execute("DELETE FROM findings")

        # norm() also collapses whitespace, so older rows entered with odd
        # spacing still match.
        vuln_index = {}
        for vuln in vulnerabilities:
            key = (norm(vuln["product"]), norm(vuln["affected_version"]))
            vuln_index.setdefault(key, []).append(vuln)

        checked_at = datetime.now(timezone.utc).isoformat()
        count = 0
        for item in inventory:
            key = (norm(item["product"]), norm(item["version"]))
            for vuln in vuln_index.get(key, ()):
                db.execute(
                    """INSERT INTO findings
                       (device_ip, cve, product, installed_version,
                        severity, summary, checked_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (item["device_ip"], vuln["cve"], item["product"],
                     item["version"], vuln["severity"], vuln["summary"],
                     checked_at)
                )
                count += 1

    log(f"[GAT-VULNDB] Exact-match review complete: {count} potential finding(s).")
    print(
        "Important: matches are leads for manual verification, not proof "
        "that a device is exploitable."
    )
    return count


def fetch_findings():
    with closing(connect_db()) as db:
        return db.execute(
            "SELECT device_ip, cve, product, installed_version, severity, "
            f"summary, checked_at FROM findings ORDER BY {SEVERITY_ORDER_SQL}, "
            "device_ip, cve"
        ).fetchall()


def show_findings():
    rows = fetch_findings()
    print("\n[GAT-VULNDB] Potential findings (leads for manual verification)")
    if not rows:
        print("None recorded. Run the audit (option 5) after adding records.")
        return
    for row in rows:
        print(f"\n{row['severity']:<9} {row['cve']}  on {row['device_ip']}")
        print(f"  {row['product']} {row['installed_version']}")
        print(f"  {row['summary']}")


def show_inventory():
    with closing(connect_db()) as db:
        rows = db.execute(
            "SELECT device_ip, product, version, added_at FROM inventory "
            "ORDER BY device_ip, product"
        ).fetchall()
    print("\n[INVENTORY] Software inventory")
    if not rows:
        print("No inventory entries yet.")
    for row in rows:
        print(f"  {row['device_ip']:<15} {row['product']} {row['version']}")
    show_findings()


def export_findings():
    rows = fetch_findings()
    stamp = datetime.now(timezone.utc)
    path = REPORTS_DIR / f"audit_{stamp.strftime('%Y%m%d_%H%M%S_%f')}.json"
    payload = {
        "tool": APP_NAME,
        "version": VERSION,
        "generated_at_utc": stamp.isoformat(),
        "finding_count": len(rows),
        "findings": [dict(row) for row in rows],
        "note": "Exact product/version matches are leads, not proof of exploitability.",
    }
    try:
        path.write_text(
            json.dumps(payload, indent=4, ensure_ascii=False), encoding="utf-8"
        )
    except OSError as exc:
        log_error("Exporting findings", exc)
        print(f"[ERROR] Could not write report: {exc}")
        return None
    log(f"[REPORT] Findings exported: {path}")
    return path


def show_dashboard():
    with closing(connect_db()) as db:
        counts = {
            "Known devices": db.execute(
                "SELECT COUNT(*) FROM devices").fetchone()[0],
            "Inventory entries": db.execute(
                "SELECT COUNT(*) FROM inventory").fetchone()[0],
            "Local vulnerability records": db.execute(
                "SELECT COUNT(*) FROM vulnerabilities").fetchone()[0],
            "Potential exact-match findings": db.execute(
                "SELECT COUNT(*) FROM findings").fetchone()[0],
            "Recorded IP scans": db.execute(
                "SELECT COUNT(*) FROM scans").fetchone()[0],
        }
        severity = db.execute(
            "SELECT severity, COUNT(*) AS total FROM findings "
            f"GROUP BY severity ORDER BY {SEVERITY_ORDER_SQL}"
        ).fetchall()
        recent = db.execute(
            "SELECT target_ip, started_at, duration_seconds, no_response "
            "FROM scans ORDER BY id DESC LIMIT 5"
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
            status = " | all checked ports undetermined" if row["no_response"] else ""
            print(
                f"  {row['target_ip']} | {row['started_at']} | "
                f"{row['duration_seconds']} sec{status}"
            )
    else:
        print("  No scans yet.")


def show_history():
    with closing(connect_db()) as db:
        rows = db.execute(
            "SELECT id, target_ip, started_at, duration_seconds, report_path, "
            "no_response FROM scans ORDER BY id DESC LIMIT 25"
        ).fetchall()
    print("\n[GAT] Recent scan history")
    if not rows:
        print("No scan history yet.")
        return
    for row in rows:
        report = row["report_path"] or "(not saved)"
        status = "  [all checked ports undetermined]" if row["no_response"] else ""
        print(
            f"#{row['id']}  {row['target_ip']}  {row['started_at']}  "
            f"{row['duration_seconds']} sec{status}\n    Report: {report}"
        )


def show_vulnerabilities():
    with closing(connect_db()) as db:
        rows = db.execute(
            "SELECT cve, product, affected_version, severity, summary, "
            "reference_url FROM vulnerabilities ORDER BY id DESC"
        ).fetchall()
    print("\n[GAT-VULNDB] Local vulnerability records")
    if not rows:
        print("No local records yet. Add records from a trusted source.")
        return
    for row in rows:
        print(f"\n{row['cve']} | {row['severity']}")
        print(f"  Product: {row['product']} {row['affected_version']}")
        print(f"  {row['summary']}")
        if row["reference_url"]:
            print(f"  Ref: {row['reference_url']}")


def map_only():
    discover_neighbors()
    try:
        path = generate_map()
        print(f"Map saved to: {path}")
        return path
    except OSError as exc:
        log_error("Generating network map", exc)
        print(f"[ERROR] Could not write map: {exc}")
        return None


def main_menu():
    while True:
        try:
            print(f"""
==================================================
 {APP_NAME} -- GAT {VERSION}
==================================================
[1]  IP Scanner + automatic Network Map
[2]  Network Map only (passive discovery)
[3]  Add local vulnerability record
[4]  Add software inventory entry
[5]  Audit inventory against local vulnerability records
[6]  Security Dashboard
[7]  Scan History
[8]  View local vulnerability records
[9]  View inventory and findings
[10] Export findings to JSON
[0]  Exit
""")
            choice = input("GAT> ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            print("\nGAT shutting down. Stay on the defensive side.")
            break

        try:
            if choice == "1":
                run_ip_scan_workflow()
            elif choice == "2":
                map_only()
            elif choice == "3":
                add_vulnerability()
            elif choice == "4":
                add_inventory()
            elif choice == "5":
                audit_inventory()
                show_findings()
            elif choice == "6":
                show_dashboard()
            elif choice == "7":
                show_history()
            elif choice == "8":
                show_vulnerabilities()
            elif choice == "9":
                show_inventory()
            elif choice == "10":
                path = export_findings()
                if path:
                    print(f"Findings exported to: {path}")
            elif choice in ("0", "q", "quit", "exit"):
                print("GAT shutting down. Stay on the defensive side.")
                break
            else:
                print("Choose a number from 0 to 10.")
        except KeyboardInterrupt:
            print("\nOperation cancelled.")
        except EOFError:
            print("\nInput closed. GAT shutting down.")
            break
        except Exception as exc:
            log_error("Unexpected menu error", exc)
            print(f"[ERROR] {exc}")

        try:
            input("\nPress Enter to return to the menu...")
        except (KeyboardInterrupt, EOFError):
            print("\nGAT shutting down. Stay on the defensive side.")
            break


def main():
    parser = argparse.ArgumentParser(description=f"{APP_NAME} {VERSION}")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--ip",
        type=argparse_ipv4,
        help="Scan one IPv4 address, then update the passive network map."
    )
    mode.add_argument(
        "--map", action="store_true",
        help="Read the neighbor cache, rebuild the network map, and exit."
    )
    mode.add_argument(
        "--audit", action="store_true",
        help="Audit inventory against local vulnerability records and exit."
    )
    parser.add_argument(
        "--version", action="version", version=f"{APP_NAME} {VERSION}"
    )
    args = parser.parse_args()

    try:
        setup()
    except (OSError, sqlite3.Error) as exc:
        print(f"[FATAL] Could not initialise GAT folders/database: {exc}",
              file=sys.stderr)
        sys.exit(1)

    try:
        if args.ip:
            target = args.ip
            print("Use this only for a system you own or are authorized to assess.")
            try:
                approval = input(
                    f"Confirm authorization for {target} (y/N): "
                ).strip().lower()
            except EOFError:
                approval = ""
            if approval in ("y", "yes"):
                scan_ip(target)
                discover_neighbors()
                try:
                    map_file = generate_map()
                    print(f"Network map: {map_file}")
                except OSError as exc:
                    log_error("Generating network map", exc)
                    print(f"[ERROR] Could not write map: {exc}")
            else:
                print("Cancelled.")
            return

        if args.map:
            map_only()
            return

        if args.audit:
            audit_inventory()
            show_findings()
            return

        main_menu()
    except KeyboardInterrupt:
        print("\nGAT shutting down. Stay on the defensive side.")
        sys.exit(130)


if __name__ == "__main__":
    main()
