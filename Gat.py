#!/usr/bin/env python3
"""
GREY AREA TEAM (GAT) 1.7
Single-file defensive network inventory and auditing toolkit.

Features:
- GAT-PORTCHECK: single IPv4 target, common TCP port checks, JSON reports
- GAT-LANMAP: passive neighbor-table discovery and HTML network map
- GAT-VULNDB: local manually maintained vulnerability records
- GAT-ASSET: device names, owners and descriptions
- GAT-SOFTWARE: installed software and versions
- GAT-LIFECYCLE: outdated, end-of-life and stale software records
- GAT-DUPLICATE: duplicate and conflicting inventory records
- GAT-EXPORT: CSV, JSON and HTML inventory exports
- GAT-TIMELINE: historical device changes
- Inventory correlation: exact product/version matches only
- Dashboard, scan history, findings view/export, rotating logs

Use only on systems and networks you own or are explicitly authorized to assess.
Standard library only. Python 3.13 compatible.

GAT is an independent project. It is not affiliated with, endorsed by, or
sponsored by the Nmap Project or any other network-scanning vendor. GAT does
not include, link to, or wrap any third-party scanning software.

1.7 changes (upgrade over 1.6; existing menu numbers and options unchanged):
- NEW: GAT-ASSET, GAT-SOFTWARE, GAT-LIFECYCLE, GAT-DUPLICATE, GAT-EXPORT,
  GAT-TIMELINE (menu 11-16; --lifecycle, --duplicates, --export, --timeline).
- SMARTER: undetermined ports get one slower retry; scans report port changes;
  discovery warns when a device's MAC address changes.
- RELIABILITY: database is backed up once before the 1.7 upgrade; JSON reports
  are written atomically; audit no longer repeats identical findings.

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
import csv
from datetime import date, datetime, timezone
import errno
import html
import io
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
VERSION = "1.7"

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
STALE_DAYS = 180
RETRY_TIMEOUT = 2.5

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


def product_key(text):
    """Loose product match: ignores case, spaces, - _ and dots."""
    return re.sub(r"[\s\-_.]+", "", norm(text))


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def write_atomic(path, text, encoding="utf-8"):
    """Write via a unique temp file so a failure never leaves a partial file."""
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding=encoding, newline="", dir=path.parent,
            prefix=path.stem + "_", suffix=".tmp", delete=False
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(text)
        tmp_path.replace(path)
    except (OSError, UnicodeError):
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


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


def backup_before_upgrade():
    """Copy a pre-1.7 database once, before any migration touches it."""
    backup_path = DATA_DIR / "gat_security_pre17.db"
    if not DB_PATH.exists() or backup_path.exists():
        return
    with closing(connect_db()) as source:
        tables = {row[0] for row in source.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if "devices" not in tables or "timeline" in tables:
            return
        with closing(sqlite3.connect(backup_path)) as target:
            source.backup(target)
    scan_logger.info("Database backed up to %s", backup_path)


def init_database():
    backup_before_upgrade()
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

            CREATE TABLE IF NOT EXISTS assets (
                ip TEXT PRIMARY KEY,
                name TEXT NOT NULL DEFAULT '',
                owner TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS lifecycle (
                product TEXT PRIMARY KEY COLLATE NOCASE,
                latest_version TEXT NOT NULL DEFAULT '',
                eol_date TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS timeline (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                device_ip TEXT NOT NULL,
                event TEXT NOT NULL,
                detail TEXT NOT NULL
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

        # GAT-TIMELINE: triggers record changes from every write path.
        db.executescript("""
            CREATE TRIGGER IF NOT EXISTS tl_device_add AFTER INSERT ON devices
            BEGIN
              INSERT INTO timeline (device_ip, event, detail)
              VALUES (NEW.ip, 'device first seen', COALESCE(NEW.mac, NEW.source));
            END;

            CREATE TRIGGER IF NOT EXISTS tl_mac AFTER UPDATE OF mac ON devices
            WHEN OLD.mac IS NOT NEW.mac
            BEGIN
              INSERT INTO timeline (device_ip, event, detail)
              VALUES (NEW.ip,
                CASE WHEN OLD.mac IS NULL THEN 'MAC recorded' ELSE 'MAC changed' END,
                COALESCE(OLD.mac || ' -> ', '') || COALESCE(NEW.mac, 'none'));
            END;

            CREATE TRIGGER IF NOT EXISTS tl_host AFTER UPDATE OF hostname ON devices
            WHEN OLD.hostname IS NOT NEW.hostname
            BEGIN
              INSERT INTO timeline (device_ip, event, detail)
              VALUES (NEW.ip, 'hostname changed',
                COALESCE(OLD.hostname, 'none') || ' -> ' || COALESCE(NEW.hostname, 'none'));
            END;

            CREATE TRIGGER IF NOT EXISTS tl_sw_add AFTER INSERT ON inventory
            BEGIN
              INSERT INTO timeline (device_ip, event, detail)
              VALUES (NEW.device_ip, 'software added', NEW.product || ' ' || NEW.version);
            END;

            CREATE TRIGGER IF NOT EXISTS tl_sw_change AFTER UPDATE OF version ON inventory
            WHEN OLD.version IS NOT NEW.version
            BEGIN
              INSERT INTO timeline (device_ip, event, detail)
              VALUES (NEW.device_ip, 'software version changed',
                NEW.product || ' ' || OLD.version || ' -> ' || NEW.version);
            END;

            CREATE TRIGGER IF NOT EXISTS tl_sw_del AFTER DELETE ON inventory
            BEGIN
              INSERT INTO timeline (device_ip, event, detail)
              VALUES (OLD.device_ip, 'software removed', OLD.product || ' ' || OLD.version);
            END;

            CREATE TRIGGER IF NOT EXISTS tl_asset_add AFTER INSERT ON assets
            BEGIN
              INSERT INTO timeline (device_ip, event, detail)
              VALUES (NEW.ip, 'asset added',
                'name=' || NEW.name || '; owner=' || NEW.owner);
            END;

            CREATE TRIGGER IF NOT EXISTS tl_asset_change AFTER UPDATE ON assets
            WHEN OLD.name IS NOT NEW.name OR OLD.owner IS NOT NEW.owner
              OR OLD.description IS NOT NEW.description
            BEGIN
              INSERT INTO timeline (device_ip, event, detail)
              VALUES (NEW.ip, 'asset changed',
                'name=' || OLD.name || ' -> ' || NEW.name ||
                '; owner=' || OLD.owner || ' -> ' || NEW.owner);
            END;

            CREATE TRIGGER IF NOT EXISTS tl_asset_del AFTER DELETE ON assets
            BEGIN
              INSERT INTO timeline (device_ip, event, detail)
              VALUES (OLD.ip, 'asset removed', 'name=' || OLD.name);
            END;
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
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        err = sock.connect_ex((host, port))
    except TimeoutError:
        # A timeout is a normal result for a filtered port, not an error.
        return None
    except OSError as exc:
        log_error(f"Port check {host}:{port}", exc)
        return None
    finally:
        if sock is not None:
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


def check_ports(target_ip, ports, timeout):
    """Check several ports in parallel; return {port: True/False/None}."""
    results = {}
    if not ports:
        return results
    with ThreadPoolExecutor(max_workers=min(16, len(ports))) as pool:
        futures = {
            pool.submit(scan_port, target_ip, port, timeout): port
            for port in ports
        }
        for fut in as_completed(futures):
            port = futures[fut]
            try:
                results[port] = fut.result()
            except Exception as exc:
                log_error(f"Port check {target_ip}:{port}", exc)
                results[port] = None
    return results


def port_labels(ports_json):
    try:
        return {f"{p['port']}/{p['service']}" for p in json.loads(ports_json)}
    except (TypeError, ValueError, KeyError):
        return None


def scan_ip(target_ip):
    target_ip = validate_ipv4(target_ip)
    print(f"\n[GAT-PORTCHECK] Scanning {target_ip}")
    print("Only common TCP ports are checked. This is not a full port scan.\n")

    started_dt = datetime.now(timezone.utc)
    started = time.monotonic()
    hostname = safe_reverse_dns(target_ip)

    ports = list(COMMON_PORTS.items())
    results = check_ports(target_ip, list(COMMON_PORTS), 0.8)
    # One slower second look at anything undetermined (slow hosts and links).
    retry = [port for port, result in results.items() if result is None]
    results.update(check_ports(target_ip, retry, RETRY_TIMEOUT))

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
        write_atomic(report_path, json.dumps(report, indent=4, ensure_ascii=False))
        log(f"[REPORT] Saved: {report_path}")
    except (OSError, UnicodeError) as exc:
        log_error("Saving scan report", exc)
        report_path = None

    # Record the scan in the database even if the report file could not be
    # written, and don't let a database error abort the workflow.
    try:
        with closing(connect_db()) as db, db:
            previous = db.execute(
                "SELECT open_ports_json FROM scans WHERE target_ip=? "
                "AND no_response=0 ORDER BY id DESC LIMIT 1", (target_ip,)
            ).fetchone()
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
            before = port_labels(previous["open_ports_json"]) if previous else None
            if before is not None and not no_response:
                now_open = port_labels(json.dumps(open_ports))
                changes = []
                if now_open - before:
                    changes.append("newly open: " + ", ".join(sorted(now_open - before)))
                if before - now_open:
                    changes.append("no longer seen open: "
                                   + ", ".join(sorted(before - now_open)))
                if changes:
                    detail = "; ".join(changes)
                    db.execute(
                        "INSERT INTO timeline (device_ip, event, detail) "
                        "VALUES (?, 'ports changed', ?)", (target_ip, detail))
                    log(f"[CHANGE] {target_ip} {detail}")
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

    now = utc_now()
    try:
        with closing(connect_db()) as db, db:
            last_id = db.execute(
                "SELECT COALESCE(MAX(id), 0) FROM timeline").fetchone()[0]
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
            for row in db.execute(
                "SELECT device_ip, detail FROM timeline "
                "WHERE id > ? AND event='MAC changed'", (last_id,)
            ):
                log(f"[WARNING] MAC changed for {row['device_ip']}: {row['detail']} "
                    "(new hardware, DHCP reuse, or possible ARP spoofing)", "warning")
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
        assets = {r["ip"]: r for r in db.execute("SELECT * FROM assets")}
    port_summary = latest_open_ports()

    def _sort_key(row):
        try:
            return (0, int(ipaddress.IPv4Address(row["ip"])), "")
        except ValueError:
            return (1, 0, row["ip"])

    devices = sorted(rows, key=_sort_key)
    generated_at = utc_now()

    cards = []
    for device in devices:
        asset = assets.get(device["ip"])
        name = (asset and asset["name"]) or device["hostname"] or device["ip"]
        details = [
            f"IP: {device['ip']}",
            f"MAC: {device['mac'] or 'Not available'}",
            f"Source: {device['source']}",
            f"Last seen: {device['last_seen']}",
        ]
        if asset and asset["owner"]:
            details.append(f"Owner: {asset['owner']}")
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

    try:
        write_atomic(MAP_PATH, page)
    except UnicodeError as exc:
        raise OSError(f"Map text could not be encoded: {exc}") from exc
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
             utc_now())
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
            (ip_text, product, version, utc_now())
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

        checked_at = utc_now()
        count = 0
        seen = set()
        for item in inventory:
            key = (norm(item["product"]), norm(item["version"]))
            for vuln in vuln_index.get(key, ()):
                identity = (item["device_ip"], norm(vuln["cve"]), key)
                if identity in seen:
                    continue
                seen.add(identity)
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
        write_atomic(path, json.dumps(payload, indent=4, ensure_ascii=False))
    except (OSError, UnicodeError) as exc:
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
            "Asset records": db.execute(
                "SELECT COUNT(*) FROM assets").fetchone()[0],
            "Timeline events": db.execute(
                "SELECT COUNT(*) FROM timeline").fetchone()[0],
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


# ---------------------------------------------------------------- GAT-ASSET

def prompt_ip():
    try:
        return validate_ipv4(input("Device IPv4 address: "))
    except ValueError as exc:
        print(f"[ERROR] Invalid IPv4 address: {exc}")
        return None


def asset_menu():
    print("\n[GAT-ASSET] [1] List  [2] Add/update  [3] Remove")
    choice = input("ASSET> ").strip()
    if choice == "1":
        with closing(connect_db()) as db:
            rows = db.execute("SELECT * FROM assets ORDER BY ip").fetchall()
        if not rows:
            print("No asset records yet.")
        for row in rows:
            print(f"  {row['ip']:<15} {row['name'] or '-'} | "
                  f"owner: {row['owner'] or '-'} | {row['description'] or '-'}")
    elif choice in ("2", "3"):
        ip_text = prompt_ip()
        if not ip_text:
            return
        with closing(connect_db()) as db:
            old = db.execute("SELECT * FROM assets WHERE ip=?", (ip_text,)).fetchone()
        if choice == "3":
            if not old:
                print("No asset record for that address.")
            elif input("Remove this asset record? (y/N): ").strip().lower() == "y":
                with closing(connect_db()) as db, db:
                    db.execute("DELETE FROM assets WHERE ip=?", (ip_text,))
                log(f"[GAT-ASSET] Removed {ip_text}.")
            return
        print("Leave blank to keep the current value; enter - to clear it.")
        values = []
        for field in ("name", "owner", "description"):
            current = old[field] if old else ""
            entered = clean(input(f"{field.title()} [{current}]: "))
            values.append("" if entered == "-" else entered or current)
        with closing(connect_db()) as db, db:
            db.execute(
                """INSERT INTO assets (ip, name, owner, description, updated_at)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(ip) DO UPDATE SET name=excluded.name,
                     owner=excluded.owner, description=excluded.description,
                     updated_at=excluded.updated_at""",
                (ip_text, *values, utc_now()))
        log(f"[GAT-ASSET] Saved {ip_text}.")
    else:
        print("Unknown choice.")


# ------------------------------------------------------------- GAT-SOFTWARE

def list_software(search=""):
    with closing(connect_db()) as db:
        rows = db.execute(
            "SELECT * FROM inventory ORDER BY device_ip, product").fetchall()
    needle = norm(search)
    rows = [r for r in rows
            if needle in norm(r["product"]) or needle == r["device_ip"]]
    if not rows:
        print("No matching software records.")
    for row in rows:
        print(f"  #{row['id']:<4} {row['device_ip']:<15} {row['product']} "
              f"{row['version']}  (confirmed {row['added_at'][:10]})")


def software_menu():
    print("\n[GAT-SOFTWARE] [1] List/search  [2] Add  "
          "[3] Update/confirm version  [4] Remove")
    choice = input("SOFTWARE> ").strip()
    if choice == "1":
        list_software(input("Product text or IP (blank for all): "))
    elif choice == "2":
        add_inventory()
    elif choice in ("3", "4"):
        list_software()
        record = input("Record number: ").strip().lstrip("#")
        if not re.fullmatch(r"\d{1,12}", record):
            print("Enter a record number.")
            return
        with closing(connect_db()) as db:
            row = db.execute("SELECT * FROM inventory WHERE id=?",
                             (int(record),)).fetchone()
        if not row:
            print("No such record.")
            return
        if choice == "4":
            prompt = f"Remove {row['product']} {row['version']}? (y/N): "
            if input(prompt).strip().lower() != "y":
                return
            with closing(connect_db()) as db, db:
                db.execute("DELETE FROM inventory WHERE id=?", (row["id"],))
            log(f"[GAT-SOFTWARE] Removed record #{row['id']}. Re-run the audit.")
            return
        version = clean(input(
            f"New version (blank confirms {row['version']}): ")) or row["version"]
        try:
            with closing(connect_db()) as db, db:
                db.execute("UPDATE inventory SET version=?, added_at=? WHERE id=?",
                           (version, utc_now(), row["id"]))
        except sqlite3.IntegrityError:
            print("That device already has this product and version.")
            return
        log(f"[GAT-SOFTWARE] Updated record #{row['id']}. Re-run the audit.")
    else:
        print("Unknown choice.")


# ------------------------------------------------------------ GAT-LIFECYCLE

def version_key(version):
    """Numeric tuple for plain dotted versions; None if not safely comparable."""
    match = re.fullmatch(r"v?(\d+(?:\.\d+)*)", norm(version))
    if not match:
        return None
    parts = [int(p) for p in match.group(1).split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def lifecycle_report():
    with closing(connect_db()) as db:
        items = db.execute(
            "SELECT * FROM inventory ORDER BY device_ip, product").fetchall()
        rules = {product_key(r["product"]): r for r in db.execute("SELECT * FROM lifecycle")}

    highest = {}
    for item in items:
        key = version_key(item["version"])
        name = product_key(item["product"])
        if key and (name not in highest or key > highest[name][0]):
            highest[name] = (key, item["version"])

    print("\n[GAT-LIFECYCLE] Software review")
    if not items:
        print("No inventory entries yet.")
        return
    today = date.today().isoformat()
    now = datetime.now(timezone.utc)
    for item in items:
        name = product_key(item["product"])
        rule = rules.get(name)
        current = version_key(item["version"])
        latest = version_key(rule["latest_version"]) if rule else None
        notes = []
        if rule and rule["eol_date"] and rule["eol_date"] <= today:
            notes.append(f"END OF LIFE since {rule['eol_date']}")
        if current and latest:
            if current < latest:
                notes.append(f"OUTDATED (latest recorded {rule['latest_version']})")
            elif not notes:
                notes.append("current per local rule")
        elif current and name in highest and current < highest[name][0]:
            notes.append(f"BEHIND other devices ({highest[name][1]})")
        if not notes:
            notes.append("UNKNOWN (no rule, or version not comparable)")
        try:
            age = (now - datetime.fromisoformat(item["added_at"])).days
            if age > STALE_DAYS:
                notes.append(f"STALE record ({age} days unconfirmed)")
        except (TypeError, ValueError):
            notes.append("record date unreadable")
        print(f"  {item['device_ip']:<15} {item['product']} {item['version']}: "
              + "; ".join(notes))


def lifecycle_menu():
    print("\n[GAT-LIFECYCLE] [1] Review  [2] Set product rule")
    choice = input("LIFECYCLE> ").strip()
    if choice == "1":
        lifecycle_report()
    elif choice == "2":
        product = clean(input("Exact product name: "))
        latest = clean(input("Latest version (optional, e.g. 9.9.1): "))
        eol = input("End-of-life date YYYY-MM-DD (optional): ").strip()
        if not product or not (latest or eol):
            print("Give a product and at least one of version or date.")
            return
        if latest and not version_key(latest):
            print("Latest version must be numbers separated by dots.")
            return
        if eol:
            try:
                eol = datetime.strptime(eol, "%Y-%m-%d").date().isoformat()
            except ValueError:
                print("Invalid date.")
                return
        with closing(connect_db()) as db, db:
            db.execute(
                "INSERT OR REPLACE INTO lifecycle VALUES (?, ?, ?, ?)",
                (product, latest, eol, utc_now()))
        log(f"[GAT-LIFECYCLE] Rule saved for {product}.")
    else:
        print("Unknown choice.")


# ------------------------------------------------------------ GAT-DUPLICATE

def find_duplicates():
    """Report likely duplicates and conflicts. Never deletes anything."""
    with closing(connect_db()) as db:
        items = db.execute("SELECT * FROM inventory ORDER BY id").fetchall()
        devices = db.execute("SELECT * FROM devices").fetchall()

    software = {}
    for item in items:
        product = product_key(item["product"])
        software.setdefault((item["device_ip"], product), []).append(item)

    results = []
    for (ip_text, _), rows in software.items():
        if len(rows) < 2:
            continue
        versions = {version_key(r["version"]) or norm(r["version"]) for r in rows}
        kind = "Likely duplicate" if len(versions) == 1 else "Version conflict/multiple"
        listing = ", ".join(
            f"#{r['id']} {r['product']} {r['version']}" for r in rows)
        results.append(f"{kind} on {ip_text}: {listing}")

    for column, label in (("mac", "MAC"), ("hostname", "hostname")):
        groups = {}
        for device in devices:
            if device[column]:
                groups.setdefault(norm(device[column]), []).append(device["ip"])
        for value, ips in groups.items():
            if len(ips) > 1:
                results.append(f"Shared {label} {value}: {', '.join(sorted(ips))}")

    print("\n[GAT-DUPLICATE] Review")
    for line in results:
        print(f"  {line}")
    if not results:
        print("  No duplicates or conflicts found.")
    else:
        print("Verify before removing anything (menu 12, option 4).")
    return results


# --------------------------------------------------------------- GAT-EXPORT

EXPORT_FIELDS = ("ip", "asset_name", "owner", "description", "hostname",
                 "mac", "last_seen", "product", "version")


def inventory_rows():
    """One row per software record, plus devices/assets without software."""
    with closing(connect_db()) as db:
        rows = db.execute("""
            WITH ips AS (
                SELECT ip FROM devices UNION SELECT ip FROM assets
                UNION SELECT device_ip FROM inventory
            )
            SELECT ips.ip AS ip, a.name AS asset_name, a.owner, a.description,
                   d.hostname, d.mac, d.last_seen, i.product, i.version
            FROM ips
            LEFT JOIN devices d ON d.ip = ips.ip
            LEFT JOIN assets a ON a.ip = ips.ip
            LEFT JOIN inventory i ON i.device_ip = ips.ip
            ORDER BY ips.ip, i.product
        """).fetchall()
    return [{f: row[f] or "" for f in EXPORT_FIELDS} for row in rows]


def csv_safe(value):
    """Stop spreadsheets from running a cell as a formula."""
    return "'" + value if value.startswith(("=", "+", "-", "@", "\t", "\r")) else value


def export_inventory(kind):
    rows = inventory_rows()
    stamp = datetime.now(timezone.utc)
    path = REPORTS_DIR / f"inventory_{stamp.strftime('%Y%m%d_%H%M%S_%f')}.{kind}"
    encoding = "utf-8"
    if kind == "csv":
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=EXPORT_FIELDS)
        writer.writeheader()
        writer.writerows({k: csv_safe(v) for k, v in r.items()} for r in rows)
        text, encoding = buffer.getvalue(), "utf-8-sig"
    elif kind == "json":
        text = json.dumps(
            {"tool": APP_NAME, "version": VERSION,
             "generated_at_utc": stamp.isoformat(), "records": rows},
            indent=4, ensure_ascii=False)
    else:
        head = "".join(f"<th>{html.escape(f)}</th>" for f in EXPORT_FIELDS)
        body = "".join(
            "<tr>" + "".join(f"<td>{html.escape(r[f])}</td>" for f in EXPORT_FIELDS)
            + "</tr>" for r in rows)
        text = (
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            "<title>GAT Inventory</title><style>body{font-family:Arial,sans-serif}"
            "table{border-collapse:collapse}td,th{border:1px solid #999;"
            "padding:6px;text-align:left}</style></head><body>"
            f"<h1>GAT Inventory</h1><p>Generated: {stamp.isoformat()}</p>"
            f"<table><tr>{head}</tr>{body}</table></body></html>")
    try:
        write_atomic(path, text, encoding)
    except (OSError, UnicodeError) as exc:
        log_error("Exporting inventory", exc)
        print(f"[ERROR] Could not write export: {exc}")
        return None
    log(f"[GAT-EXPORT] {len(rows)} row(s) saved: {path}")
    return path


def export_menu():
    kind = input("\n[GAT-EXPORT] Format (csv/json/html/all): ").strip().lower()
    if kind not in ("csv", "json", "html", "all"):
        print("Unknown format.")
        return
    for item in (("csv", "json", "html") if kind == "all" else (kind,)):
        export_inventory(item)


# ------------------------------------------------------------- GAT-TIMELINE

def show_timeline(ip_text=None, limit=50):
    query = "SELECT * FROM timeline"
    params = []
    if ip_text:
        query += " WHERE device_ip=?"
        params.append(ip_text)
    with closing(connect_db()) as db:
        rows = db.execute(query + " ORDER BY id DESC LIMIT ?",
                          (*params, limit)).fetchall()
    print("\n[GAT-TIMELINE] Device changes (newest first, UTC)")
    if not rows:
        print("No changes recorded yet (history starts with 1.7).")
    for row in rows:
        print(f"  {row['at'][:19]}  {row['device_ip']:<15} "
              f"{row['event']}: {row['detail']}")


def timeline_menu():
    text = input("Device IPv4 address (blank for all): ").strip()
    if text:
        try:
            text = validate_ipv4(text)
        except ValueError as exc:
            print(f"[ERROR] Invalid IPv4 address: {exc}")
            return
    show_timeline(text or None)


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
[11] GAT-ASSET      (names, owners, descriptions)
[12] GAT-SOFTWARE   (installed software and versions)
[13] GAT-LIFECYCLE  (outdated software)
[14] GAT-DUPLICATE  (duplicate records)
[15] GAT-EXPORT     (CSV / JSON / HTML)
[16] GAT-TIMELINE   (device history)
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
            elif choice == "11":
                asset_menu()
            elif choice == "12":
                software_menu()
            elif choice == "13":
                lifecycle_menu()
            elif choice == "14":
                find_duplicates()
            elif choice == "15":
                export_menu()
            elif choice == "16":
                timeline_menu()
            elif choice in ("0", "q", "quit", "exit"):
                print("GAT shutting down. Stay on the defensive side.")
                break
            else:
                print("Choose a number from 0 to 16.")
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
    mode.add_argument("--lifecycle", action="store_true",
                      help="Review outdated software records and exit.")
    mode.add_argument("--duplicates", action="store_true",
                      help="Report duplicate records and exit.")
    mode.add_argument("--export", choices=("csv", "json", "html"),
                      help="Export the inventory and exit.")
    mode.add_argument("--timeline", action="store_true",
                      help="Show recent device changes and exit.")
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

        if args.lifecycle:
            lifecycle_report()
            return

        if args.duplicates:
            find_duplicates()
            return

        if args.export:
            if export_inventory(args.export) is None:
                sys.exit(1)
            return

        if args.timeline:
            show_timeline()
            return

        main_menu()
    except KeyboardInterrupt:
        print("\nGAT shutting down. Stay on the defensive side.")
        sys.exit(130)


if __name__ == "__main__":
    main()
