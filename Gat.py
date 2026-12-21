#!/usr/bin/env python3
"""
GREY AREA TEAM (GAT) 1.8
Single-file defensive network inventory and auditing toolkit.

Features:
- GAT-PORTCHECK: single IPv4 target, common TCP port checks, JSON reports
- GAT-LANMAP: passive neighbor-table discovery, reverse DNS lookups, 3D tree map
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

Privacy note: GAT-LANMAP reads the local neighbor/ARP cache and does not probe
the LAN. It does perform reverse DNS lookups for discovered IPv4 addresses.
Those lookups can send DNS queries to the configured resolver(s).

1.8 changes (bugfix release over 1.7; existing menu numbers and options unchanged):
- NEW: the GAT-LANMAP page is an interactive offline 3D tree map
  (root -> IPv4 /24 groups -> devices) with selectable one-to-all links and
  an optional full-mesh view.
- MAP UPGRADE (1.8): dimensional node shading with gradients and glow,
  improved /24 spacing, smooth camera motion, Top/Front/Side/Default presets,
  device search, subnet/device/scan-status filters, selected-subnet
  highlighting, stats cards, hover tooltips, mobile controls and a clearer
  logical-vs-illustrative legend. The page remains fully offline.
- FIX: neighbor parsing now uses the last IPv4 token on a line, so a hostname
  that contains an IP-like token can no longer be recorded as the device
  address. Incomplete/failed entries are matched as whole tokens only.
- FIX: neighbor discovery falls back from `ip neigh` to `arp -a` on systems
  without the `ip` command (minimal Linux, BSD/other Unix).
- FIX: duplicate review shows the stored hostname/MAC text instead of the
  lower-cased comparison form, and lists addresses in numeric order. The
  menu 12 removal hint is printed only when software duplicates exist.
- FIX: CSV export also escapes cells that have leading spaces before a formula
  character (= + - @), closing a spreadsheet formula-injection bypass.
- FIX: safe_reverse_dns() releases its semaphore slot if thread creation fails
  for any reason.
- FIX: lifecycle rules use the loose product key as their single identity:
  saving a rule replaces any existing rule that normalizes to the same
  product. Review picks rules deterministically when old duplicates exist.
- FIX: lifecycle review no longer labels the newest comparable version as
  UNKNOWN when no local rule exists. It now says "no local rule",
  "no latest version in local rule", or "BEHIND other devices" as applicable.
- FIX: the asset-changed timeline trigger now includes the description, and
  the trigger is recreated so existing 1.7 databases get the fix.
- FIX: asset and software removal prompts accept "yes", not only "y".
- FIX: --map exits with code 1 when the map cannot be written; CLI database
  errors are logged and exit cleanly with code 1 instead of a traceback.
- HARDENING: schema migrations are versioned with PRAGMA user_version and run
  in one transaction. A pre-migration backup is written atomically. Failed
  migrations roll back cleanly.
- IMPROVED: lifecycle version comparison handles epochs, named prereleases
  (alpha/beta/rc/dev/aN/bN), build suffixes and vendor revisions. Numeric-only
  suffixes such as -1 or -150-generic are treated as vendor revisions after
  the release (for example 8.2p1, 1:2.3.4-1ubuntu1, 5.4.0-150-generic).
- SECURITY: reference URL validation rejects malformed ports, empty ports,
  invalid hostnames and whitespace/control characters.
- DOCS: reverse DNS lookups in passive discovery are documented in the header,
  map page, menu and --map help.
- TESTS: regression tests added in tests/test_gat.py.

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
from string import Template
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
VERSION = "1.8"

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
SCHEMA_VERSION = 2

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


def schema_version(db):
    row = db.execute("PRAGMA user_version").fetchone()
    return int(row[0]) if row and row[0] is not None else 0


def backup_before_migration(from_version):
    """Write a consistent backup before a schema migration touches the DB."""
    backup_path = DATA_DIR / f"gat_security_pre_v{SCHEMA_VERSION}.db"
    if not DB_PATH.exists() or backup_path.exists():
        return
    tmp_path = None
    try:
        with closing(connect_db()) as source:
            tables = {row[0] for row in source.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            if "devices" not in tables:
                return
            with tempfile.NamedTemporaryFile(
                    dir=DATA_DIR, prefix="gat_backup_", suffix=".tmp",
                    delete=False) as tmp_file:
                tmp_path = Path(tmp_file.name)
            with closing(sqlite3.connect(tmp_path)) as target:
                source.backup(target)
        tmp_path.replace(backup_path)
        tmp_path = None
        scan_logger.info(
            "Database backed up to %s before migrating schema v%s to v%s",
            backup_path, from_version, SCHEMA_VERSION)
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _migration_1_baseline(db):
    """Create the schema and apply 1.4-1.7 upgrades idempotently."""
    table_statements = (
        """CREATE TABLE IF NOT EXISTS devices (
            ip TEXT PRIMARY KEY,
            mac TEXT,
            hostname TEXT,
            last_seen TEXT NOT NULL,
            source TEXT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_ip TEXT NOT NULL,
            started_at TEXT NOT NULL,
            duration_seconds REAL NOT NULL,
            open_ports_json TEXT NOT NULL,
            report_path TEXT,
            no_response INTEGER NOT NULL DEFAULT 0
        )""",
        """CREATE TABLE IF NOT EXISTS vulnerabilities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cve TEXT NOT NULL,
            product TEXT NOT NULL,
            affected_version TEXT NOT NULL,
            severity TEXT NOT NULL,
            summary TEXT NOT NULL,
            reference_url TEXT,
            created_at TEXT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS inventory (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_ip TEXT NOT NULL,
            product TEXT NOT NULL,
            version TEXT NOT NULL,
            added_at TEXT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_ip TEXT NOT NULL,
            cve TEXT NOT NULL,
            product TEXT NOT NULL,
            installed_version TEXT NOT NULL,
            severity TEXT NOT NULL,
            summary TEXT NOT NULL,
            checked_at TEXT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS assets (
            ip TEXT PRIMARY KEY,
            name TEXT NOT NULL DEFAULT '',
            owner TEXT NOT NULL DEFAULT '',
            description TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS lifecycle (
            product TEXT PRIMARY KEY COLLATE NOCASE,
            latest_version TEXT NOT NULL DEFAULT '',
            eol_date TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS timeline (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
            device_ip TEXT NOT NULL,
            event TEXT NOT NULL,
            detail TEXT NOT NULL
        )""",
    )
    for statement in table_statements:
        db.execute(statement)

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

    index_statements = (
        """CREATE UNIQUE INDEX IF NOT EXISTS idx_inventory_unique
        ON inventory(device_ip, product COLLATE NOCASE, version COLLATE NOCASE)""",
        """CREATE UNIQUE INDEX IF NOT EXISTS idx_vuln_unique
        ON vulnerabilities(cve COLLATE NOCASE, product COLLATE NOCASE,
                           affected_version COLLATE NOCASE)""",
    )
    for statement in index_statements:
        db.execute(statement)

    # GAT-TIMELINE triggers (the 1.8 asset trigger is migration 2).
    trigger_statements = (
        """CREATE TRIGGER IF NOT EXISTS tl_device_add AFTER INSERT ON devices
        BEGIN
          INSERT INTO timeline (device_ip, event, detail)
          VALUES (NEW.ip, 'device first seen', COALESCE(NEW.mac, NEW.source));
        END""",
        """CREATE TRIGGER IF NOT EXISTS tl_mac AFTER UPDATE OF mac ON devices
        WHEN OLD.mac IS NOT NEW.mac
        BEGIN
          INSERT INTO timeline (device_ip, event, detail)
          VALUES (NEW.ip,
            CASE WHEN OLD.mac IS NULL THEN 'MAC recorded' ELSE 'MAC changed' END,
            COALESCE(OLD.mac || ' -> ', '') || COALESCE(NEW.mac, 'none'));
        END""",
        """CREATE TRIGGER IF NOT EXISTS tl_host AFTER UPDATE OF hostname ON devices
        WHEN OLD.hostname IS NOT NEW.hostname
        BEGIN
          INSERT INTO timeline (device_ip, event, detail)
          VALUES (NEW.ip, 'hostname changed',
            COALESCE(OLD.hostname, 'none') || ' -> ' || COALESCE(NEW.hostname, 'none'));
        END""",
        """CREATE TRIGGER IF NOT EXISTS tl_sw_add AFTER INSERT ON inventory
        BEGIN
          INSERT INTO timeline (device_ip, event, detail)
          VALUES (NEW.device_ip, 'software added', NEW.product || ' ' || NEW.version);
        END""",
        """CREATE TRIGGER IF NOT EXISTS tl_sw_change AFTER UPDATE OF version ON inventory
        WHEN OLD.version IS NOT NEW.version
        BEGIN
          INSERT INTO timeline (device_ip, event, detail)
          VALUES (NEW.device_ip, 'software version changed',
            NEW.product || ' ' || OLD.version || ' -> ' || NEW.version);
        END""",
        """CREATE TRIGGER IF NOT EXISTS tl_sw_del AFTER DELETE ON inventory
        BEGIN
          INSERT INTO timeline (device_ip, event, detail)
          VALUES (OLD.device_ip, 'software removed', OLD.product || ' ' || OLD.version);
        END""",
        """CREATE TRIGGER IF NOT EXISTS tl_asset_add AFTER INSERT ON assets
        BEGIN
          INSERT INTO timeline (device_ip, event, detail)
          VALUES (NEW.ip, 'asset added',
            'name=' || NEW.name || '; owner=' || NEW.owner);
        END""",
        """CREATE TRIGGER IF NOT EXISTS tl_asset_del AFTER DELETE ON assets
        BEGIN
          INSERT INTO timeline (device_ip, event, detail)
          VALUES (OLD.ip, 'asset removed', 'name=' || OLD.name);
        END""",
    )
    for statement in trigger_statements:
        db.execute(statement)


def _migration_2_asset_description_trigger(db):
    """1.8: recreate the asset-changed trigger with description detail."""
    db.execute("DROP TRIGGER IF EXISTS tl_asset_change")
    db.execute("""CREATE TRIGGER tl_asset_change AFTER UPDATE ON assets
        WHEN OLD.name IS NOT NEW.name OR OLD.owner IS NOT NEW.owner
          OR OLD.description IS NOT NEW.description
        BEGIN
          INSERT INTO timeline (device_ip, event, detail)
          VALUES (NEW.ip, 'asset changed',
            'name=' || OLD.name || ' -> ' || NEW.name ||
            '; owner=' || OLD.owner || ' -> ' || NEW.owner ||
            '; description=' || OLD.description || ' -> ' || NEW.description);
        END""")


MIGRATIONS = (
    (1, "baseline schema and 1.4-1.7 upgrades", _migration_1_baseline),
    (2, "asset-changed trigger includes description",
     _migration_2_asset_description_trigger),
)


def run_migrations(db):
    """Apply pending migrations atomically and record PRAGMA user_version."""
    db.execute("BEGIN IMMEDIATE")
    try:
        # Read the version only after taking the write lock. A second GAT
        # process that waited on the lock must see the version the first
        # process committed, not an earlier unlocked read.
        current = schema_version(db)
        if current > SCHEMA_VERSION:
            raise sqlite3.DatabaseError(
                f"Database schema version {current} is newer than supported "
                f"version {SCHEMA_VERSION}."
            )
        if current == SCHEMA_VERSION:
            db.rollback()
            return current
        for version, description, migrate in MIGRATIONS:
            if version > current:
                scan_logger.info(
                    "Applying schema migration v%s: %s", version, description)
                migrate(db)
                db.execute(f"PRAGMA user_version = {int(version)}")
        final_version = schema_version(db)
        if final_version != SCHEMA_VERSION:
            raise sqlite3.DatabaseError(
                f"Database migration stopped at schema version {final_version}; "
                f"expected {SCHEMA_VERSION}."
            )
        db.commit()
    except BaseException:
        db.rollback()
        raise
    return final_version


def init_database():
    if DB_PATH.exists():
        with closing(connect_db()) as db:
            current = schema_version(db)
        if current < SCHEMA_VERSION:
            backup_before_migration(current)
    with closing(connect_db()) as db:
        current = schema_version(db)
        if current > SCHEMA_VERSION:
            raise sqlite3.DatabaseError(
                f"Database schema version {current} is newer than supported "
                f"version {SCHEMA_VERSION}."
            )
        if current < SCHEMA_VERSION:
            new_version = run_migrations(db)
            if new_version != current:
                scan_logger.info(
                    "Database schema migrated from v%s to v%s",
                    current, new_version)


def ip_sort_key(ip_text):
    """Numeric IPv4 order first, then malformed/non-IPv4 text."""
    try:
        return (0, int(ipaddress.IPv4Address(ip_text)), "")
    except ValueError:
        return (1, 0, str(ip_text))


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
    """Reverse DNS lookup (can send a DNS query). Time-bounded daemon thread."""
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
    except Exception:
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
        # Skip incomplete/failed entries on macOS/BSD/Linux. Compare whole
        # tokens so a hostname like "failed-over.lan" is not skipped.
        tokens = {token.strip("()").lower() for token in line.split()}
        if "incomplete" in tokens or "failed" in tokens:
            continue
        # Use the last IPv4 token on the line: arp -a may print a hostname
        # before the address (for example "printer-10.0.0.5 (192.168.1.9)").
        ip_match = None
        for match in _IP_PATTERN.finditer(line):
            ip_match = match
        if ip_match is None:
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

    # Fall back to commands when /proc is missing, unreadable, or empty.
    if not lines:
        system = platform.system().lower()
        commands = (
            [["arp", "-a"]] if system in ("windows", "darwin")
            else [["ip", "neigh"], ["arp", "-a"]]
        )
        loaded = False
        last_exc = None
        for command in commands:
            try:
                # errors="replace": localized/OEM-codepage output must never
                # raise UnicodeDecodeError here.
                completed = subprocess.run(
                    command, capture_output=True, text=True,
                    encoding="utf-8", errors="replace",
                    timeout=8, check=False
                )
                output = completed.stdout
                if completed.returncode != 0 and not output.strip():
                    raise RuntimeError(
                        completed.stderr.strip()
                        or "Neighbor command returned no data."
                    )
                lines = output.splitlines()
                loaded = True
                break
            except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
                last_exc = exc
        if not loaded:
            if proc_readable:
                # The kernel table was readable and simply empty; the command
                # fallback is best-effort, so treat this as "no neighbors".
                return []
            log_error("Passive neighbor discovery", last_exc)
            print(f"[GAT-LANMAP] Could not read neighbor table: {last_exc}")
            return None
    return lines


def discover_neighbors():
    """Read the local OS neighbor/ARP cache; does not probe the LAN.

    Reverse DNS lookups for discovered addresses may send DNS queries to the
    configured resolver(s).
    """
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


def latest_map_scan_info():
    """Return ({ip: ports summary}, {ip: scan status}) from latest scans."""
    summary = {}
    statuses = {}
    with closing(connect_db()) as db:
        rows = db.execute(
            "SELECT target_ip, open_ports_json, no_response FROM scans "
            "WHERE id IN (SELECT MAX(id) FROM scans GROUP BY target_ip)"
        ).fetchall()
    for row in rows:
        ip = str(row["target_ip"])
        if row["no_response"]:
            summary[ip] = "all checked ports undetermined (filtered or offline)"
            statuses[ip] = "no-response"
            continue
        try:
            ports = json.loads(row["open_ports_json"])
            if not isinstance(ports, list):
                raise ValueError("open_ports_json is not a list")
            text = ", ".join(f"{p['port']}/{p['service']}" for p in ports)
        except (TypeError, ValueError, KeyError):
            statuses[ip] = "unreadable"
            continue
        summary[ip] = text or "none found"
        statuses[ip] = "open" if ports else "no-open-ports"
    return summary, statuses


def latest_open_ports():
    """{ip: 'port/service, ...'} from the most recent scan of each device."""
    return latest_map_scan_info()[0]


def map_field(row, key, default=""):
    """Read a DB row or dict field safely for map generation."""
    try:
        value = row[key]
    except (KeyError, IndexError, TypeError):
        return default
    return default if value is None else value


SCAN_STATUS_LABELS = {
    "open": "open ports found",
    "no-open-ports": "scanned, no open ports",
    "no-response": "all checked ports undetermined",
    "unscanned": "not scanned",
    "unreadable": "scan record unreadable",
}


def map_subnet_label(ip_text):
    """IPv4 /24 prefix used only for logical grouping in the 3D tree map."""
    try:
        address = ipaddress.IPv4Address(ip_text)
    except ValueError:
        return "Other devices"
    return str(ipaddress.IPv4Network(f"{address}/24", strict=False))


def build_map_graph(devices, assets, port_summary, scan_status=None):
    """Build root -> logical IPv4 /24 group -> observed device map nodes."""
    assets = assets or {}
    port_summary = port_summary or {}
    status_map = scan_status or {}
    groups = {}
    used_ips = set()
    for index, device in enumerate(devices or []):
        raw_ip = str(map_field(device, "ip", "")).strip()
        ip = raw_ip or f"unknown-{index + 1}"
        if ip in used_ips:
            ip = f"{ip}#{index + 1}"
        used_ips.add(ip)
        groups.setdefault(map_subnet_label(ip), []).append((ip, device))

    def subnet_sort_key(label):
        try:
            network = ipaddress.IPv4Network(label)
            return (0, int(network.network_address), label)
        except ValueError:
            return (1, 0, label)

    nodes = [{"id": "root", "kind": "root", "label": f"{APP_NAME} Network"}]
    for subnet in sorted(groups, key=subnet_sort_key):
        subnet_id = "subnet:" + subnet
        nodes.append({
            "id": subnet_id, "kind": "subnet", "label": subnet,
            "parent": "root",
        })
        for ip, device in sorted(groups[subnet],
                                 key=lambda pair: ip_sort_key(pair[0])):
            asset = assets.get(ip)
            asset_name = str(map_field(asset, "name", "") if asset else "")
            hostname = str(map_field(device, "hostname", ""))
            label = asset_name or hostname or ip
            if ip in status_map:
                status = str(status_map[ip])
            elif ip in port_summary:
                summary_text = str(port_summary[ip])
                if "undetermined" in summary_text:
                    status = "no-response"
                elif summary_text in ("", "none found"):
                    status = "no-open-ports"
                else:
                    status = "open"
            else:
                status = "unscanned"
            nodes.append({
                "id": "device:" + ip,
                "kind": "device",
                "label": label,
                "parent": subnet_id,
                "ip": ip,
                "mac": str(map_field(device, "mac", "")),
                "hostname": hostname,
                "asset_name": asset_name,
                "owner": str(map_field(asset, "owner", "") if asset else ""),
                "description": str(map_field(asset, "description", "")
                                   if asset else ""),
                "source": str(map_field(device, "source", "")),
                "last_seen": str(map_field(device, "last_seen", "")),
                "ports": str(port_summary.get(ip, "") or ""),
                "scan_status": status,
            })
    return nodes


def generate_map():
    with closing(connect_db()) as db:
        rows = db.execute(
            "SELECT ip, mac, hostname, last_seen, source FROM devices"
        ).fetchall()
        assets = {}
        for row in db.execute("SELECT * FROM assets"):
            ip_text = str(map_field(row, "ip", "")).strip()
            if ip_text:
                assets[ip_text] = row
    port_summary, scan_status = latest_map_scan_info()

    devices = sorted(
        rows, key=lambda row: ip_sort_key(str(map_field(row, "ip", "")))
    )
    generated_at = utc_now()
    graph_nodes = build_map_graph(
        devices, assets, port_summary, scan_status
    )
    device_count = sum(1 for n in graph_nodes if n["kind"] == "device")
    subnet_count = sum(1 for n in graph_nodes if n["kind"] == "subnet")
    open_count = sum(
        1 for n in graph_nodes
        if n["kind"] == "device" and n.get("scan_status") == "open"
    )
    graph_json = (
        json.dumps({"nodes": graph_nodes}, ensure_ascii=False)
        .replace("<", "\\u003c")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )

    cards = []
    for device in devices:
        ip = str(map_field(device, "ip", ""))
        asset = assets.get(ip)
        name = ((str(map_field(asset, "name", "")) if asset else "")
                or str(map_field(device, "hostname", "")) or ip or "Unknown")
        status = scan_status.get(ip, "unscanned")
        details = [
            f"IP: {ip or 'Unknown'}",
            f"MAC: {map_field(device, 'mac', '') or 'Not available'}",
            f"Source: {map_field(device, 'source', '') or 'Unknown'}",
            f"Last seen: {map_field(device, 'last_seen', '') or 'Unknown'}",
            f"Scan status: {SCAN_STATUS_LABELS.get(status, status)}",
        ]
        owner = map_field(asset, "owner", "") if asset else ""
        if owner:
            details.append(f"Owner: {owner}")
        description = map_field(asset, "description", "") if asset else ""
        if description:
            details.append(f"Description: {description}")
        if ip in port_summary:
            details.append(f"Open ports (last scan): {port_summary[ip]}")
        cards.append(
            '<div class="device"><h3>' + html.escape(name) + '</h3><p>' +
            '<br>'.join(html.escape(str(item)) for item in details) +
            '</p></div>'
        )

    body = (
        '<div class="grid">' + "\n".join(cards) + '</div>' if cards
        else '<p class="empty">No devices recorded yet. '
             'Run IP Scanner or passive discovery.</p>'
    )
    template = Template(r'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GAT Network Map -- 3D Tree</title>
<style>
:root{color-scheme:dark}
*{box-sizing:border-box}
[hidden]{display:none!important}
body{background:#0d131b;color:#e8edf4;font-family:Arial,sans-serif;margin:0;padding:22px}
h1{color:#78d6c6;margin:0 0 8px;font-size:1.45rem}
.note{color:#b7c2d0;max-width:1120px;line-height:1.5;margin:6px 0}
.note strong{color:#e8edf4}
.meta{color:#8a95a5;font-size:0.88em;margin:6px 0 14px}
.dashboard{display:grid;grid-template-columns:repeat(4,minmax(120px,1fr));gap:10px;margin:0 0 12px}
.stat{background:linear-gradient(160deg,#172534,#111a24);border:1px solid #2d4052;border-radius:10px;padding:10px 12px;min-width:0}
.stat strong{display:block;color:#9be8da;font-size:1.35rem;line-height:1.2}
.stat span{display:block;color:#9fb0c3;font-size:.78rem;margin-top:2px}
.toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:stretch;margin:0 0 12px}
.search-wrap{position:relative;flex:1 1 280px;min-width:210px}
.toolbar input,.toolbar select,.toolbar button{min-height:38px;background:#141e29;color:#e8edf4;border:1px solid #35506a;border-radius:8px;padding:7px 10px;font:inherit;font-size:.88rem}
.toolbar input{width:100%}
.toolbar input::placeholder{color:#8194a8}
.toolbar input:focus,.toolbar select:focus,button:focus-visible{outline:2px solid #78d6c6;outline-offset:1px}
.toolbar select{max-width:100%}
.search-results{position:absolute;z-index:20;left:0;right:0;top:calc(100% + 4px);max-height:290px;overflow:auto;background:#101a24;border:1px solid #3a536a;border-radius:10px;box-shadow:0 12px 28px rgba(0,0,0,.45)}
.search-result{display:block;width:100%;text-align:left;background:transparent;border:0;border-bottom:1px solid #223446;border-radius:0;padding:8px 10px;cursor:pointer;color:#e8edf4}
.search-result:hover,.search-result:focus{background:#1b2f42}
.search-result strong{display:block;color:#ffe2a0;font-size:.9rem}
.search-result span{display:block;color:#9fb0c3;font-size:.77rem;margin-top:2px}
.search-empty{color:#9fb0c3;padding:9px 10px;font-size:.82rem}
.layout{display:grid;grid-template-columns:minmax(0,1fr) 310px;gap:14px;align-items:stretch}
.stage{display:flex;flex-direction:column;background:radial-gradient(circle at 50% 42%,#172636 0,#0c1219 72%);border:1px solid #2d4052;border-radius:12px;min-height:520px;height:68vh;overflow:hidden}
.stage-controls{display:flex;flex-wrap:wrap;gap:7px 10px;align-items:center;padding:8px 10px;background:rgba(10,16,23,.78);border-bottom:1px solid #263a4d;font-size:.82rem;color:#cbd6e2;position:relative;z-index:5}
.btn-group{display:inline-flex;gap:4px}
button{background:#1b2b3a;color:#e8edf4;border:1px solid #3a536a;border-radius:8px;padding:6px 10px;cursor:pointer;font:inherit}
button:hover{background:#243a4f}
.preset.active{background:#274c5b;border-color:#78d6c6;color:#d8fff8}
.stage-controls label{display:inline-flex;align-items:center;gap:5px;background:rgba(13,19,27,.72);border:1px solid #2d4052;border-radius:8px;padding:5px 8px;cursor:pointer;user-select:none}
.stage-controls input{accent-color:#78d6c6}
.status{font-size:.76rem;color:#9fb5ca;background:rgba(13,19,27,.72);border:1px solid #2d4052;border-radius:8px;padding:4px 8px;min-width:0;overflow-wrap:anywhere}
.canvas-wrap{position:relative;flex:1 1 auto;min-height:0}
#map{width:100%;height:100%;display:block;cursor:grab;touch-action:none}
#map.dragging{cursor:grabbing}
.tooltip{position:absolute;z-index:15;max-width:290px;white-space:pre-line;pointer-events:none;background:rgba(9,15,22,.95);color:#e8f1fa;border:1px solid #4a6b86;border-radius:8px;padding:7px 9px;font-size:.78rem;line-height:1.4;box-shadow:0 8px 22px rgba(0,0,0,.45)}
.legend{position:absolute;left:9px;right:9px;bottom:9px;display:flex;flex-wrap:wrap;gap:7px 11px;font-size:.74rem;color:#b7c2d0;background:rgba(10,16,23,.82);border:1px solid #2d4052;border-radius:8px;padding:6px 9px;pointer-events:none}
.legend span{display:inline-flex;align-items:center;gap:4px;pointer-events:auto;cursor:help}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;box-shadow:0 0 6px rgba(255,255,255,.18)}
.dot.root{background:radial-gradient(circle at 35% 30%,#e2fff9,#78d6c6 55%,#236d66)}
.dot.subnet{background:radial-gradient(circle at 35% 30%,#e2efff,#6fa8ff 55%,#254b8a)}
.dot.device{background:radial-gradient(circle at 35% 30%,#fff3cc,#ffc857 55%,#8b5c12)}
.dot.selected{background:radial-gradient(circle at 35% 30%,#ffd9cc,#ff8a65 55%,#8f3b20);box-shadow:0 0 7px rgba(255,138,101,.65)}
.line{display:inline-block;width:24px;height:0;border-top:2px solid #78d6c6;border-radius:2px}
.line.solid{border-top-color:#78d6c6}
.line.one{border-top:2px dashed #ff8a65}
.line.mesh{border-top:2px dotted rgba(120,214,198,.6)}
aside{background:#141e29;border:1px solid #2d4052;border-radius:12px;padding:14px;overflow-wrap:anywhere;min-height:180px;max-height:68vh;overflow-y:auto}
aside h2{margin:6px 0 8px;color:#91c8ff;font-size:1.05rem}
aside h3{margin:12px 0 4px;color:#9fb2c7;font-size:.8rem;text-transform:uppercase;letter-spacing:.05em}
aside p{margin:4px 0;color:#d4dde8;line-height:1.45;font-size:.9rem}
aside .hint{color:#9fb0c3;font-size:.8rem;border-top:1px solid #223446;margin-top:10px;padding-top:8px}
.keyline{display:flex;justify-content:space-between;gap:8px;border-bottom:1px solid #223446;padding:5px 0;font-size:.86rem}
.keyline span:first-child{color:#8fa3b8;flex:0 0 auto}
.keyline span:last-child{text-align:right}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:.74rem;background:#22384c;color:#9ed9ff}
.cards-title{margin:22px 0 0;color:#78d6c6;font-size:1.1rem}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px;margin-top:12px}
.device{background:#141e29;border:1px solid #2d4052;border-radius:10px;padding:13px;overflow-wrap:anywhere;font-size:.9rem}
.device h3{margin:0 0 6px;color:#91c8ff;font-size:1rem}
.device p{margin:0;line-height:1.55;color:#cbd6e2}
.empty{color:#b7c2d0;line-height:1.5}
@media (max-width:920px){.layout{grid-template-columns:1fr}.dashboard{grid-template-columns:repeat(2,1fr)}aside{max-height:none}}
@media (max-width:720px){
body{padding:12px}
h1{font-size:1.18rem}
.dashboard{gap:7px}
.stat{padding:8px 10px}
.stat strong{font-size:1.15rem}
.toolbar{gap:6px}
.search-wrap{flex-basis:100%;min-width:0}
.toolbar select{flex:1 1 140px}
.toolbar input,.toolbar select,.toolbar button,.stage-controls button,.stage-controls label{min-height:40px}
.stage-controls button{min-width:40px}
.stage{height:62vh;min-height:430px}
.stage-controls{padding:7px;gap:6px}
.stage-controls label{padding:7px 8px}
.status{flex-basis:100%}
.legend{left:5px;right:5px;bottom:5px;gap:5px 8px;font-size:.68rem;padding:5px 7px}
}
@media (max-width:380px){
body{padding:8px}
.stage{height:72vh;min-height:560px}
.stage-controls{padding:6px;gap:5px;font-size:.78rem}
.stage-controls button{padding:5px 7px}
.stage-controls label{padding:5px 6px;font-size:.76rem}
.legend{font-size:.62rem;gap:4px 6px;padding:4px 6px}
.toolbar select{flex-basis:100%}
}
</style>
</head>
<body>
<h1>GREY AREA TEAM -- 3D Network Tree</h1>
<p class="note"><strong>Observed devices</strong> come from GAT scans and the computer's neighbor/ARP cache. The tree groups them <strong>logically by IPv4 /24 prefix</strong>. All lines (tree, one-to-all, mesh) are <strong>illustrative visualization links only</strong>; GAT does not measure or claim physical network connections or physical topology.
Hostnames may come from reverse DNS lookups for cached addresses, which can send DNS queries to configured resolvers.</p>
<p class="meta">Generated: $generated | $device_count observed device(s) | $subnet_count logical /24 group(s) | Drag to rotate, wheel or buttons to zoom, click a node for details.</p>
<section class="dashboard" aria-label="Map summary">
  <div class="stat" title="Devices observed in GAT scans or the local neighbor/ARP cache"><strong id="statDevices">$device_count</strong><span>Observed devices</span></div>
  <div class="stat" title="Logical IPv4 /24 groups; not measured subnet masks"><strong id="statSubnets">$subnet_count</strong><span>Logical /24 groups</span></div>
  <div class="stat" title="Devices that pass the current filters and search"><strong id="statVisible">$device_count</strong><span>Visible after filters</span></div>
  <div class="stat" title="Visible devices whose latest scan found open ports"><strong id="statOpen">$open_count</strong><span>Visible with open ports</span></div>
</section>
<section class="toolbar" aria-label="Search and filters">
  <div class="search-wrap" id="searchWrap">
    <input id="searchInput" type="search" autocomplete="off" spellcheck="false" placeholder="Search IP, hostname or asset name" aria-label="Search devices by IP, hostname or asset name" title="Type an IP address, hostname or asset name; press Enter to select the first match">
    <div id="searchResults" class="search-results" role="listbox" aria-label="Search results" hidden></div>
  </div>
  <select id="subnetFilter" title="Show one logical IPv4 /24 group" aria-label="Filter by logical IPv4 /24 group">
    <option value="all">All /24 groups</option>
  </select>
  <select id="deviceFilter" title="Filter devices by naming data" aria-label="Filter by device naming">
    <option value="all">All devices</option>
    <option value="asset">Has asset name</option>
    <option value="named">Named (asset or hostname)</option>
    <option value="unnamed">IP only (unnamed)</option>
  </select>
  <select id="scanFilter" title="Filter by latest scan status" aria-label="Filter by scan status">
    <option value="all">All scan statuses</option>
    <option value="open">Open ports found</option>
    <option value="no-open-ports">Scanned, no open ports</option>
    <option value="no-response">All ports undetermined</option>
    <option value="unscanned">Not scanned</option>
    <option value="unreadable">Unreadable scan record</option>
  </select>
  <button type="button" id="clearFilters" title="Reset search, subnet, device and scan filters">Clear filters</button>
</section>
<div class="layout">
  <div class="stage">
    <div class="stage-controls" role="toolbar" aria-label="3D map controls">
      <div class="btn-group" role="group" aria-label="Camera presets">
        <button type="button" class="preset active" data-preset="default" title="Default 3D camera view">Default</button>
        <button type="button" class="preset" data-preset="top" title="Top view: look straight down from above">Top</button>
        <button type="button" class="preset" data-preset="front" title="Front view">Front</button>
        <button type="button" class="preset" data-preset="side" title="Side view">Side</button>
      </div>
      <div class="btn-group" role="group" aria-label="Zoom controls">
        <button type="button" id="zoomOut" title="Zoom out" aria-label="Zoom out">-</button>
        <button type="button" id="zoomIn" title="Zoom in" aria-label="Zoom in">+</button>
      </div>
      <label title="Draw dashed illustrative lines between visible devices (maximum 120)"><input type="checkbox" id="meshToggle"> <span id="meshLabel">Show device mesh</span></label>
      <label title="Slowly rotate the camera automatically"><input type="checkbox" id="spinToggle"> Auto-rotate</label>
      <span class="status" id="status" aria-live="polite"></span>
    </div>
    <div class="canvas-wrap" id="canvasWrap">
      <canvas id="map" aria-label="Interactive 3D network tree map"></canvas>
      <div class="tooltip" id="tooltip" role="tooltip" hidden></div>
      <div class="legend" aria-label="Legend">
        <span title="Logical tree root; not a scanned gateway"><i class="dot root"></i>Root</span>
        <span title="Logical IPv4 /24 grouping only; not a measured subnet mask"><i class="dot subnet"></i>/24 group (logical)</span>
        <span title="Device observed in GAT scans or the local neighbor/ARP cache"><i class="dot device"></i>Observed device</span>
        <span title="Solid tree line: logical grouping only"><i class="line solid"></i>Grouping (logical)</span>
        <span title="Dashed orange line: selected node to visible devices; illustrative only, not a measured connection"><i class="line one"></i>One-to-all links (illustrative)</span>
        <span title="Faint dashed line: mesh between visible devices; illustrative only, not measured"><i class="line mesh"></i>Mesh (illustrative)</span>
        <span title="Selected node and its logical /24 group are highlighted"><i class="dot selected"></i>Selected / subnet highlight</span>
      </div>
    </div>
  </div>
  <aside id="details" aria-live="polite">
    <h2>Network map</h2>
    <p>Select a node in the 3D view to inspect it and highlight links from that node to every other visible device.</p>
    <p>Observed devices come from GAT scans and the local neighbor/ARP cache. IPv4 /24 groups are logical buckets. All lines are visualization links only, not confirmed physical connections.</p>
    <p class="hint">Tip: drag to rotate. Use the mouse wheel or +/- to zoom. Hover a node for a quick tooltip.</p>
  </aside>
</div>
<h2 class="cards-title">Device details</h2>
$cards
<script id="gat-graph" type="application/json">$graph_json</script>
<script>
(function () {
  "use strict";
  var dataEl = document.getElementById("gat-graph");
  var data = { nodes: [] };
  try {
    data = JSON.parse(dataEl ? dataEl.textContent : "{}");
  } catch (err) {
    data = { nodes: [] };
  }
  var canvas = document.getElementById("map");
  var canvasWrap = document.getElementById("canvasWrap");
  var ctx = canvas.getContext("2d");
  var details = document.getElementById("details");
  var statusEl = document.getElementById("status");
  var tooltip = document.getElementById("tooltip");
  var meshToggle = document.getElementById("meshToggle");
  var meshLabel = document.getElementById("meshLabel");
  var spinToggle = document.getElementById("spinToggle");
  var searchWrap = document.getElementById("searchWrap");
  var searchInput = document.getElementById("searchInput");
  var searchResults = document.getElementById("searchResults");
  var subnetFilter = document.getElementById("subnetFilter");
  var deviceFilter = document.getElementById("deviceFilter");
  var scanFilter = document.getElementById("scanFilter");
  var clearFiltersBtn = document.getElementById("clearFilters");
  var statDevices = document.getElementById("statDevices");
  var statSubnets = document.getElementById("statSubnets");
  var statVisible = document.getElementById("statVisible");
  var statOpen = document.getElementById("statOpen");
  var zoomInBtn = document.getElementById("zoomIn");
  var zoomOutBtn = document.getElementById("zoomOut");
  var presetButtons = Array.prototype.slice.call(
    document.querySelectorAll(".preset")
  );

  var SCAN_LABELS = {
    "open": "Open ports found",
    "no-open-ports": "Scanned, no open ports",
    "no-response": "All checked ports undetermined",
    "unscanned": "Not scanned",
    "unreadable": "Scan record unreadable"
  };
  var MAX_MESH_DEVICES = 120;
  var PRESETS = {
    default: { yaw: 0.55, pitch: 0.32, zoom: 1 },
    top: { yaw: 0, pitch: 1.42, zoom: 1 },
    front: { yaw: 0, pitch: 0.04, zoom: 1 },
    side: { yaw: Math.PI / 2, pitch: 0.04, zoom: 1 }
  };
  var GOLDEN_ANGLE = 2.399963229728653;

  function clamp(value, low, high) {
    return Math.max(low, Math.min(high, value));
  }

  function truncateLabel(text, limit) {
    var value = String(text || "");
    return value.length > limit ? value.slice(0, limit - 1) + "..." : value;
  }

  function statusLabel(status) {
    return SCAN_LABELS[status] || "Unknown";
  }

  function makeEl(tag, className, text) {
    var element = document.createElement(tag);
    if (className) { element.className = className; }
    if (text !== undefined) { element.textContent = text; }
    return element;
  }

  function addKey(parent, key, value) {
    if (!value) { return; }
    var row = makeEl("div", "keyline");
    row.appendChild(makeEl("span", null, key));
    row.appendChild(makeEl("span", null, String(value)));
    parent.appendChild(row);
  }

  // Normalize embedded graph data so malformed rows cannot break the map.
  var nodes = [];
  var byId = Object.create(null);
  var rawNodes = (data && Array.isArray(data.nodes)) ? data.nodes : [];
  rawNodes.forEach(function (raw, index) {
    if (!raw || typeof raw !== "object") { return; }
    var kind = raw.kind === "root" || raw.kind === "subnet" ||
      raw.kind === "device" ? raw.kind : "device";
    var id = String(raw.id || (kind + ":" + index));
    if (byId[id]) { return; }
    var status = SCAN_LABELS[raw.scan_status] ? String(raw.scan_status) :
      "unscanned";
    var node = {
      id: id,
      kind: kind,
      label: String(raw.label || raw.ip || id),
      parent: raw.parent ? String(raw.parent) : null,
      ip: String(raw.ip || ""),
      hostname: String(raw.hostname || ""),
      asset_name: String(raw.asset_name || ""),
      mac: String(raw.mac || ""),
      owner: String(raw.owner || ""),
      description: String(raw.description || ""),
      source: String(raw.source || ""),
      last_seen: String(raw.last_seen || ""),
      ports: String(raw.ports || ""),
      scan_status: status,
      x: 0, y: 0, z: 0
    };
    byId[id] = node;
    nodes.push(node);
  });

  var rootNode = null;
  nodes.forEach(function (n) {
    if (n.kind === "root" && !rootNode) { rootNode = n; }
  });
  if (!rootNode) {
    rootNode = {
      id: "root", kind: "root", label: "Network root", parent: null,
      ip: "", hostname: "", asset_name: "", mac: "", owner: "",
      description: "", source: "", last_seen: "", ports: "",
      scan_status: "unscanned", x: 0, y: 0, z: 0
    };
    byId[rootNode.id] = rootNode;
    nodes.unshift(rootNode);
  }
  rootNode.parent = null;
  var preDevices = nodes.filter(function (n) { return n.kind === "device"; });
  var needsOrphan = preDevices.some(function (n) {
    return !n.parent || !byId[n.parent] || byId[n.parent].kind !== "subnet";
  });
  if (needsOrphan) {
    var orphanId = "subnet:Other devices";
    var orphan = byId[orphanId];
    if (!orphan || orphan.kind !== "subnet") {
      orphan = {
        id: orphanId, kind: "subnet", label: "Other devices",
        parent: rootNode.id, ip: "", hostname: "", asset_name: "",
        mac: "", owner: "", description: "", source: "", last_seen: "",
        ports: "", scan_status: "unscanned", x: 0, y: 0, z: 0
      };
      byId[orphanId] = orphan;
      nodes.push(orphan);
    }
    preDevices.forEach(function (n) {
      if (!n.parent || !byId[n.parent] || byId[n.parent].kind !== "subnet") {
        n.parent = orphanId;
      }
    });
  }
  var subnets = nodes.filter(function (n) { return n.kind === "subnet"; });
  subnets.forEach(function (sn) {
    if (!sn.parent || !byId[sn.parent] || byId[sn.parent].kind !== "root") {
      sn.parent = rootNode.id;
    }
  });
  var devices = nodes.filter(function (n) { return n.kind === "device"; });
  var memberCounts = Object.create(null);
  devices.forEach(function (n) {
    memberCounts[n.parent] = (memberCounts[n.parent] || 0) + 1;
  });

  // Stable 3D layout: subnets on a ring; devices on golden-angle cones.
  var center = { x: 0, y: 0, z: 0 };
  var extent = 200;
  var fov = 480;
  (function layoutNodes() {
    rootNode.x = 0; rootNode.y = 210; rootNode.z = 0;
    var subnetTotal = subnets.length;
    var subnetRadius = subnetTotal <= 1 ? 0 :
      Math.min(420, 200 + subnetTotal * 22);
    subnets.forEach(function (sn, index) {
      var angle = subnetTotal === 1 ? 0 :
        (Math.PI * 2 * index / subnetTotal) + 0.35;
      sn.x = Math.cos(angle) * subnetRadius;
      sn.y = 88;
      sn.z = Math.sin(angle) * subnetRadius;
      var children = devices.filter(function (n) {
        return n.parent === sn.id;
      });
      var count = children.length;
      var maxRing = subnetTotal === 1 ? 330 :
        Math.max(55, Math.min(105, 280 / Math.sqrt(subnetTotal)));
      children.forEach(function (dn, j) {
        var t = (j + 0.5) / Math.max(1, count);
        var radius = count === 1 ? 0 : maxRing * Math.sqrt(t);
        var a = j * GOLDEN_ANGLE + (subnetTotal === 1 ? 0 : angle);
        var dx = count === 1 ? Math.cos(angle) * 78 : Math.cos(a) * radius;
        var dz = count === 1 ? Math.sin(angle) * 78 : Math.sin(a) * radius;
        dn.x = sn.x + dx;
        dn.z = sn.z + dz;
        dn.y = -16 - (count === 1 ? 0 : radius * 0.26) - (j % 3) * 5;
      });
    });
    var minX = Infinity, maxX = -Infinity;
    var minY = Infinity, maxY = -Infinity;
    var minZ = Infinity, maxZ = -Infinity;
    nodes.forEach(function (n) {
      minX = Math.min(minX, n.x); maxX = Math.max(maxX, n.x);
      minY = Math.min(minY, n.y); maxY = Math.max(maxY, n.y);
      minZ = Math.min(minZ, n.z); maxZ = Math.max(maxZ, n.z);
    });
    if (!isFinite(minX)) {
      minX = maxX = minY = maxY = minZ = maxZ = 0;
    }
    center = {
      x: (minX + maxX) / 2,
      y: (minY + maxY) / 2,
      z: (minZ + maxZ) / 2
    };
    extent = Math.max(maxX - minX, maxY - minY, maxZ - minZ, 200);
    fov = extent * 2.4;
  })();

  // Pre-rendered node sprites: gradient sphere, rim light and soft glow.
  function hexToRgba(hex, alpha) {
    var raw = String(hex).replace("#", "");
    var number = parseInt(raw, 16);
    return "rgba(" + ((number >> 16) & 255) + "," +
      ((number >> 8) & 255) + "," + (number & 255) + "," + alpha + ")";
  }

  function createNodeSprite(light, mid, dark) {
    var sprite = document.createElement("canvas");
    var size = 128;
    sprite.width = size;
    sprite.height = size;
    var c = sprite.getContext("2d");
    var cx = size / 2, cy = size / 2;
    var glow = c.createRadialGradient(cx, cy, 16, cx, cy, 64);
    glow.addColorStop(0, hexToRgba(mid, 0.4));
    glow.addColorStop(0.55, hexToRgba(mid, 0.13));
    glow.addColorStop(1, hexToRgba(mid, 0));
    c.fillStyle = glow;
    c.beginPath();
    c.arc(cx, cy, 64, 0, Math.PI * 2);
    c.fill();
    var sphere = c.createRadialGradient(cx - 12, cy - 13, 3, cx, cy, 42);
    sphere.addColorStop(0, light);
    sphere.addColorStop(0.48, mid);
    sphere.addColorStop(1, dark);
    c.beginPath();
    c.arc(cx, cy, 42, 0, Math.PI * 2);
    c.fillStyle = sphere;
    c.fill();
    c.lineWidth = 2;
    c.strokeStyle = "rgba(255,255,255,0.2)";
    c.beginPath();
    c.arc(cx, cy, 39, Math.PI * 1.08, Math.PI * 1.72);
    c.stroke();
    return sprite;
  }

  var sprites = {
    root: createNodeSprite("#e2fff9", "#78d6c6", "#1d655f"),
    subnet: createNodeSprite("#e2efff", "#6fa8ff", "#24498a"),
    device: createNodeSprite("#fff3cc", "#ffc857", "#87580f")
  };

  var width = 1, height = 1, dpr = 1;
  var yaw = PRESETS.default.yaw;
  var pitch = PRESETS.default.pitch;
  var zoom = PRESETS.default.zoom;
  var goalYaw = yaw, goalPitch = pitch, goalZoom = zoom;
  var selectedId = null;
  var hoverId = null;
  var pulse = 0;
  var pointer = null;
  var projectedList = [];
  var projectedById = Object.create(null);
  var visibleNodes = [rootNode];
  var visibleDevices = devices.slice();
  var visibleIds = Object.create(null);
  var searchMatches = [];
  var searchMatchIds = Object.create(null);
  var renderQueued = false;
  var lastTs = 0;

  function resizeCanvas() {
    var rect = canvas.getBoundingClientRect();
    width = Math.max(1, Math.round(rect.width));
    height = Math.max(1, Math.round(rect.height));
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.max(1, Math.round(width * dpr));
    canvas.height = Math.max(1, Math.round(height * dpr));
  }

  function findNode(clientX, clientY) {
    var rect = canvas.getBoundingClientRect();
    var mx = clientX - rect.left;
    var my = clientY - rect.top;
    // projectedList is sorted far to near; test the nearest drawn node first.
    for (var i = projectedList.length - 1; i >= 0; i--) {
      var p = projectedList[i];
      var dx = mx - p.x;
      var dy = my - p.y;
      var hit = Math.max(13, p.r + 6);
      if (dx * dx + dy * dy <= hit * hit) {
        return p.node.id;
      }
    }
    return null;
  }

  function tooltipText(node) {
    if (node.kind === "device") {
      var parent = byId[node.parent];
      var lines = [node.label];
      if (node.ip) {
        lines.push("IP: " + node.ip + (parent ? " | Group: " + parent.label : ""));
      }
      lines.push("Scan: " + statusLabel(node.scan_status));
      if (node.ports) { lines.push("Ports: " + node.ports); }
      lines.push("Observed device - click for details");
      return lines.join("\n");
    }
    if (node.kind === "subnet") {
      return node.label + "\nLogical IPv4 /24 group (" +
        (memberCounts[node.id] || 0) + " observed device(s))\n" +
        "Logical grouping only, not a measured subnet mask";
    }
    return node.label + "\nLogical tree root\n" +
      "Observed devices are grouped by IPv4 /24 prefix";
  }

  function showTooltipFor(node, clientX, clientY) {
    if (!node) { tooltip.hidden = true; return; }
    tooltip.textContent = tooltipText(node);
    tooltip.hidden = false;
    var wrapRect = canvasWrap.getBoundingClientRect();
    var x = clientX - wrapRect.left + 14;
    var y = clientY - wrapRect.top + 14;
    var tw = tooltip.offsetWidth;
    var th = tooltip.offsetHeight;
    x = Math.min(Math.max(6, x), Math.max(6, wrapRect.width - tw - 6));
    y = Math.min(Math.max(6, y), Math.max(6, wrapRect.height - th - 6));
    tooltip.style.left = x + "px";
    tooltip.style.top = y + "px";
  }

  function oneToAllTargets(node) {
    if (!node) { return []; }
    if (node.kind === "device") {
      return visibleDevices.filter(function (n) { return n.id !== node.id; });
    }
    return visibleDevices;
  }

  function renderDetails(node) {
    details.textContent = "";
    if (!node) {
      details.appendChild(makeEl("h2", null, "Network map"));
      details.appendChild(makeEl("p", null,
        "Select a node in the 3D view to inspect it and highlight links from that node to every other visible device."));
      details.appendChild(makeEl("p", null,
        "Observed devices come from GAT scans and the local neighbor/ARP cache. IPv4 /24 groups are logical buckets. All lines are visualization links only, not confirmed physical connections."));
      details.appendChild(makeEl("p", "hint",
        "Tip: drag to rotate. Use the mouse wheel or +/- to zoom. Hover a node for a quick tooltip."));
      return;
    }
    var kindLabel = node.kind === "root" ? "Logical root" :
      (node.kind === "subnet" ? "Logical IPv4 /24 group" : "Observed device");
    details.appendChild(makeEl("span", "badge", kindLabel));
    details.appendChild(makeEl("h2", null, node.label));
    if (node.kind === "device") {
      addKey(details, "IP", node.ip);
      addKey(details, "Hostname", node.hostname);
      if (node.asset_name && node.asset_name !== node.label) {
        addKey(details, "Asset name", node.asset_name);
      }
      addKey(details, "MAC", node.mac || "Not available");
      addKey(details, "Owner", node.owner);
      addKey(details, "Description", node.description);
      addKey(details, "Source", node.source);
      addKey(details, "Last seen", node.last_seen);
      addKey(details, "Scan status", statusLabel(node.scan_status));
      var portsValue = node.ports;
      if (!portsValue) {
        if (node.scan_status === "unscanned") {
          portsValue = "No scan recorded";
        } else if (node.scan_status === "unreadable") {
          portsValue = "Scan record unreadable";
        } else if (node.scan_status === "no-response") {
          portsValue = "All checked ports undetermined";
        } else {
          portsValue = "None recorded";
        }
      }
      addKey(details, "Open ports (last scan)", portsValue);
      var parent = byId[node.parent];
      addKey(details, "Logical /24 group", parent ? parent.label : "root");
      addKey(details, "One-to-all links",
        oneToAllTargets(node).length + " visible device link(s)");
      details.appendChild(makeEl("p", "hint",
        "Observed device. Links are illustrative only, not confirmed physical connections."));
    } else if (node.kind === "subnet") {
      var allMembers = devices.filter(function (n) { return n.parent === node.id; });
      var shownMembers = visibleDevices.filter(function (n) {
        return n.parent === node.id;
      });
      addKey(details, "Group prefix", node.label);
      addKey(details, "Observed devices", String(allMembers.length));
      addKey(details, "Visible in filters", String(shownMembers.length));
      addKey(details, "Grouping basis", "IPv4 /24 prefix (logical only)");
      addKey(details, "One-to-all links",
        oneToAllTargets(node).length + " visible device link(s)");
      details.appendChild(makeEl("h3", null, "Devices in this group"));
      var names = allMembers.slice(0, 24).map(function (n) { return n.label; });
      if (allMembers.length > 24) {
        names.push("... and " + (allMembers.length - 24) + " more");
      }
      details.appendChild(makeEl("p", null, names.join(", ") || "No devices"));
      details.appendChild(makeEl("p", "hint",
        "Logical grouping only. A /24 prefix is not a measured subnet mask or a physical link."));
    } else {
      addKey(details, "Role", "Logical tree root (not a scanned gateway)");
      addKey(details, "Logical /24 groups", String(subnets.length));
      addKey(details, "Observed devices", String(devices.length));
      addKey(details, "Visible devices", String(visibleDevices.length));
      addKey(details, "One-to-all links",
        oneToAllTargets(node).length + " visible device link(s)");
      details.appendChild(makeEl("p", "hint",
        "The root and tree lines show logical grouping only. All links are illustrative, not measured physical connections."));
    }
  }

  function updateStats() {
    statDevices.textContent = String(devices.length);
    statSubnets.textContent = String(subnets.length);
    statVisible.textContent = String(visibleDevices.length);
    statOpen.textContent = String(visibleDevices.filter(function (n) {
      return n.scan_status === "open";
    }).length);
  }

  function updateStatus() {
    var cap = MAX_MESH_DEVICES;
    if (meshLabel) {
      if (visibleDevices.length === 0) {
        meshLabel.textContent = devices.length === 0
          ? "Show device mesh"
          : "Show device mesh (no visible devices)";
      } else if (visibleDevices.length <= cap) {
        meshLabel.textContent = "Show full mesh (all visible devices)";
      } else {
        meshLabel.textContent = "Show mesh (first " + cap + " of " +
          visibleDevices.length + " visible)";
      }
    }
    var shown = visibleDevices.length === devices.length
      ? devices.length + " device(s)"
      : visibleDevices.length + " of " + devices.length + " device(s)";
    var text = shown;
    if (meshToggle.checked && visibleDevices.length > cap) {
      text += " | mesh: first " + cap;
    }
    if (selectedId && byId[selectedId]) {
      text += " | selected: " + truncateLabel(byId[selectedId].label, 26);
    }
    if (devices.length === 0) {
      text += " | no devices recorded yet";
    } else if (visibleDevices.length === 0) {
      text += " | no devices match filters";
    }
    statusEl.textContent = text;
  }

  function clearPresetActive() {
    presetButtons.forEach(function (btn) { btn.classList.remove("active"); });
  }

  function applyPreset(name) {
    var preset = PRESETS[name] || PRESETS.default;
    var twoPi = Math.PI * 2;
    var diff = ((preset.yaw - goalYaw + Math.PI) % twoPi + twoPi) % twoPi -
      Math.PI;
    goalYaw = goalYaw + diff;
    goalPitch = preset.pitch;
    goalZoom = preset.zoom;
    spinToggle.checked = false;
    presetButtons.forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-preset") === name);
    });
    requestRender();
  }

  function selectNode(id) {
    selectedId = id && byId[id] && visibleIds[id] ? id : null;
    hoverId = null;
    tooltip.hidden = true;
    pulse = selectedId ? 1 : 0;
    renderDetails(selectedId ? byId[selectedId] : null);
    updateStatus();
    requestRender();
  }

  function applyFilters() {
    var subnetValue = subnetFilter.value;
    var deviceValue = deviceFilter.value;
    var scanValue = scanFilter.value;
    visibleIds = Object.create(null);
    visibleNodes = [rootNode];
    visibleDevices = [];
    visibleIds[rootNode.id] = true;
    var visibleSubnetIds = Object.create(null);
    devices.forEach(function (n) {
      var ok = true;
      if (subnetValue !== "all" && n.parent !== subnetValue) {
        ok = false;
      }
      if (ok && deviceValue === "asset" && !n.asset_name) {
        ok = false;
      }
      if (ok && deviceValue === "named" && !(n.asset_name || n.hostname)) {
        ok = false;
      }
      if (ok && deviceValue === "unnamed" &&
          (n.asset_name || n.hostname)) {
        ok = false;
      }
      if (ok && scanValue !== "all" && n.scan_status !== scanValue) {
        ok = false;
      }
      if (ok) {
        visibleDevices.push(n);
        visibleNodes.push(n);
        visibleIds[n.id] = true;
        visibleSubnetIds[n.parent] = true;
      }
    });
    subnets.forEach(function (sn) {
      var show = subnetValue === sn.id ||
        (subnetValue === "all" && visibleSubnetIds[sn.id]);
      if (show) {
        visibleNodes.push(sn);
        visibleIds[sn.id] = true;
      }
    });
    if (selectedId && !visibleIds[selectedId]) {
      selectedId = null;
      hoverId = null;
      tooltip.hidden = true;
    }
    updateStats();
    updateStatus();
    renderDetails(selectedId ? byId[selectedId] : null);
    requestRender();
  }

  function clearSearch() {
    searchInput.value = "";
    searchMatches = [];
    searchMatchIds = Object.create(null);
    searchResults.textContent = "";
    searchResults.hidden = true;
    requestRender();
  }

  function setSearchMatches(query) {
    searchMatchIds = Object.create(null);
    searchMatches = [];
    searchResults.textContent = "";
    var q = String(query || "").trim().toLowerCase();
    if (!q) {
      searchResults.hidden = true;
      requestRender();
      return;
    }
    devices.forEach(function (n) {
      var haystack = (n.ip + " " + n.hostname + " " + n.asset_name +
        " " + n.label).toLowerCase();
      if (haystack.indexOf(q) !== -1) {
        searchMatches.push(n);
        searchMatchIds[n.id] = true;
      }
    });
    searchMatches.slice(0, 12).forEach(function (n) {
      var btn = makeEl("button", "search-result");
      btn.type = "button";
      btn.setAttribute("role", "option");
      btn.title = "Select and locate " + n.label;
      btn.appendChild(makeEl("strong", null, n.label));
      var parts = [n.ip];
      if (n.asset_name && n.hostname) { parts.push(n.hostname); }
      parts.push(statusLabel(n.scan_status));
      btn.appendChild(makeEl("span", null, parts.join(" - ")));
      btn.addEventListener("mousedown", function (ev) { ev.preventDefault(); });
      btn.addEventListener("click", function () {
        chooseSearchResult(n.id);
      });
      searchResults.appendChild(btn);
    });
    if (searchMatches.length === 0) {
      searchResults.appendChild(makeEl("div", "search-empty",
        "No matching devices"));
    } else if (searchMatches.length > 12) {
      searchResults.appendChild(makeEl("div", "search-empty",
        (searchMatches.length - 12) + " more match(es); type more to narrow"));
    }
    searchResults.hidden = false;
    requestRender();
  }

  function chooseSearchResult(id) {
    var node = byId[id];
    if (!node) { return; }
    if (!visibleIds[id]) {
      subnetFilter.value = "all";
      deviceFilter.value = "all";
      scanFilter.value = "all";
      applyFilters();
    }
    clearSearch();
    selectNode(id);
  }

  function resetAllFilters() {
    subnetFilter.value = "all";
    deviceFilter.value = "all";
    scanFilter.value = "all";
    clearSearch();
    applyFilters();
  }

  function strokeEdges(list, color, width, dash) {
    if (!list.length) { return; }
    ctx.strokeStyle = color;
    ctx.lineWidth = width;
    ctx.setLineDash(dash);
    ctx.beginPath();
    for (var i = 0; i < list.length; i++) {
      ctx.moveTo(list[i][0].x, list[i][0].y);
      ctx.lineTo(list[i][1].x, list[i][1].y);
    }
    ctx.stroke();
  }

  function draw() {
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);
    var baseScale = Math.min(width, height) / (extent * 1.35);
    var cosYaw = Math.cos(yaw), sinYaw = Math.sin(yaw);
    var cosPitch = Math.cos(pitch), sinPitch = Math.sin(pitch);

    projectedList = visibleNodes.map(function (n) {
      var x = n.x - center.x;
      var y = n.y - center.y;
      var z = n.z - center.z;
      var x1 = x * cosYaw - z * sinYaw;
      var z1 = x * sinYaw + z * cosYaw;
      var y1 = y * cosPitch - z1 * sinPitch;
      var z2 = y * sinPitch + z1 * cosPitch;
      var k = fov / Math.max(fov * 0.25, fov + z2);
      return {
        node: n,
        x: width / 2 + x1 * baseScale * zoom * k,
        y: height / 2 - y1 * baseScale * zoom * k,
        z: z2,
        k: k,
        r: 6
      };
    });
    projectedList.sort(function (a, b) { return b.z - a.z; });
    projectedById = Object.create(null);
    projectedList.forEach(function (p) { projectedById[p.node.id] = p; });

    var selectedNode = selectedId ? byId[selectedId] : null;
    var selectedSubnetId = selectedNode ?
      (selectedNode.kind === "device" ? selectedNode.parent :
        (selectedNode.kind === "subnet" ? selectedNode.id : null)) : null;
    var selectedPoint = selectedNode ? projectedById[selectedId] : null;

    if (meshToggle.checked && visibleDevices.length > 1) {
      var meshDevices = visibleDevices.slice(0, MAX_MESH_DEVICES);
      ctx.strokeStyle = "rgba(120, 214, 198, 0.15)";
      ctx.lineWidth = 1;
      ctx.setLineDash([2, 5]);
      ctx.beginPath();
      for (var i = 0; i < meshDevices.length; i++) {
        var pa = projectedById[meshDevices[i].id];
        if (!pa) { continue; }
        for (var j = i + 1; j < meshDevices.length; j++) {
          var pb = projectedById[meshDevices[j].id];
          if (!pb) { continue; }
          ctx.moveTo(pa.x, pa.y);
          ctx.lineTo(pb.x, pb.y);
        }
      }
      ctx.stroke();
    }

    var subnetEdges = [], deviceEdges = [];
    var subnetHighlightEdges = [], selectedTreeEdges = [];
    visibleNodes.forEach(function (n) {
      if (!n.parent) { return; }
      var a = projectedById[n.id];
      var b = projectedById[n.parent];
      if (!a || !b) { return; }
      var edge = [a, b];
      if (n.kind === "subnet") {
        if (n.id === selectedSubnetId) {
          subnetHighlightEdges.push(edge);
        } else {
          subnetEdges.push(edge);
        }
      } else {
        if (n.id === selectedId) {
          selectedTreeEdges.push(edge);
        } else if (n.parent === selectedSubnetId) {
          subnetHighlightEdges.push(edge);
        } else {
          deviceEdges.push(edge);
        }
      }
    });
    strokeEdges(deviceEdges, "rgba(111, 168, 255, 0.34)", 1.2, []);
    strokeEdges(subnetEdges, "rgba(120, 214, 198, 0.5)", 1.6, []);
    strokeEdges(subnetHighlightEdges, "rgba(158, 217, 255, 0.82)", 2.1, []);
    strokeEdges(selectedTreeEdges, "rgba(158, 217, 255, 0.95)", 2.6, []);
    ctx.setLineDash([]);

    if (selectedPoint) {
      var targets = oneToAllTargets(selectedNode);
      if (targets.length) {
        ctx.strokeStyle = "rgba(255, 138, 101, 0.72)";
        ctx.lineWidth = 1.8;
        ctx.setLineDash([7, 5]);
        ctx.beginPath();
        targets.forEach(function (n) {
          var p = projectedById[n.id];
          if (!p) { return; }
          ctx.moveTo(selectedPoint.x, selectedPoint.y);
          ctx.lineTo(p.x, p.y);
        });
        ctx.stroke();
        ctx.setLineDash([]);
      }
    }

    ctx.textBaseline = "middle";
    projectedList.forEach(function (p) {
      var n = p.node;
      var baseR = n.kind === "root" ? 11 : (n.kind === "subnet" ? 8.5 : 6.5);
      var r = Math.max(5, baseR * Math.sqrt(p.k) *
        (0.9 + 0.12 * Math.min(zoom, 1.8)));
      p.r = r;
      var depthAlpha = clamp(0.5 + (p.k - 0.72) * 0.95, 0.45, 1);
      ctx.globalAlpha = depthAlpha;

      if (n.id === selectedId) {
        ctx.beginPath();
        ctx.arc(p.x, p.y, r + 7 + pulse * 10, 0, Math.PI * 2);
        ctx.fillStyle = "rgba(255, 138, 101, " +
          (0.14 + pulse * 0.14) + ")";
        ctx.fill();
        ctx.beginPath();
        ctx.arc(p.x, p.y, r + 3.5 + pulse * 3, 0, Math.PI * 2);
        ctx.strokeStyle = "#ff8a65";
        ctx.lineWidth = 2;
        ctx.stroke();
      } else if (n.id === selectedSubnetId) {
        ctx.beginPath();
        ctx.arc(p.x, p.y, r + 5.5, 0, Math.PI * 2);
        ctx.strokeStyle = "rgba(120, 214, 198, 0.92)";
        ctx.lineWidth = 2.2;
        ctx.stroke();
      }
      if (n.id === hoverId && n.id !== selectedId) {
        ctx.beginPath();
        ctx.arc(p.x, p.y, r + 3, 0, Math.PI * 2);
        ctx.strokeStyle = "rgba(158, 217, 255, 0.85)";
        ctx.lineWidth = 1.5;
        ctx.stroke();
      }
      if (searchMatchIds[n.id]) {
        ctx.beginPath();
        ctx.arc(p.x, p.y, r + 4.5, 0, Math.PI * 2);
        ctx.strokeStyle = "rgba(255, 255, 255, 0.9)";
        ctx.lineWidth = 1.6;
        ctx.stroke();
      }
      var sprite = sprites[n.kind] || sprites.device;
      var spriteSize = r * 3.06;
      ctx.drawImage(sprite, p.x - spriteSize / 2, p.y - spriteSize / 2,
        spriteSize, spriteSize);
      ctx.globalAlpha = 1;
    });

    var labelRects = [];
    function overlapsLabel(rect) {
      for (var k = 0; k < labelRects.length; k++) {
        var r = labelRects[k];
        if (rect.x < r.x + r.w + 3 && rect.x + rect.w + 3 > r.x &&
            rect.y < r.y + r.h + 2 && rect.y + rect.h + 2 > r.y) {
          return true;
        }
      }
      return false;
    }
    projectedList.forEach(function (p) {
      var n = p.node;
      var priority = n.kind !== "device" || n.id === selectedId ||
        n.id === hoverId || searchMatchIds[n.id];
      if (!priority && visibleDevices.length > 70) { return; }
      var label = truncateLabel(n.label, n.kind === "device" ? 24 : 30);
      var fontSize = n.kind === "root" ? 13 : 11;
      ctx.font = (n.kind === "root" ? "bold " : "") + fontSize +
        "px Arial, sans-serif";
      var textWidth = ctx.measureText(label).width;
      var lineHeight = fontSize + 4;
      var gap = p.r + 5;
      var spots = [
        { x: p.x + gap, y: p.y - lineHeight / 2 },
        { x: p.x - gap - textWidth, y: p.y - lineHeight / 2 },
        { x: p.x - textWidth / 2, y: p.y - gap - lineHeight },
        { x: p.x - textWidth / 2, y: p.y + gap }
      ];
      var chosen = null;
      for (var si = 0; si < spots.length; si++) {
        var rect = { x: spots[si].x, y: spots[si].y,
          w: textWidth, h: lineHeight };
        if (rect.x < 4 || rect.x + rect.w > width - 4 ||
            rect.y < 4 || rect.y + rect.h > height - 78) {
          continue;
        }
        if (!overlapsLabel(rect)) {
          chosen = { rect: rect, x: rect.x, y: rect.y + lineHeight / 2 - 1 };
          break;
        }
      }
      if (!chosen) {
        if (!priority) { return; }
        chosen = {
          rect: { x: spots[0].x, y: p.y - lineHeight / 2,
            w: textWidth, h: lineHeight },
          x: spots[0].x,
          y: p.y - 1
        };
        chosen.rect.x = Math.min(chosen.rect.x, width - textWidth - 4);
        chosen.rect.x = Math.max(4, chosen.rect.x);
        chosen.x = chosen.rect.x;
      }
      labelRects.push(chosen.rect);
      ctx.textAlign = "left";
      ctx.globalAlpha = clamp(0.6 + (p.k - 0.72) * 0.8, 0.55, 1);
      ctx.lineWidth = 3;
      ctx.strokeStyle = "rgba(8, 13, 19, 0.88)";
      ctx.strokeText(label, chosen.x, chosen.y);
      ctx.fillStyle = n.kind === "root" ? "#c7fff3" :
        (n.kind === "subnet" ? "#cfe3ff" : "#ffe6a8");
      ctx.fillText(label, chosen.x, chosen.y);
      ctx.globalAlpha = 1;
    });
  }

  function requestRender() {
    if (!renderQueued) {
      renderQueued = true;
      window.requestAnimationFrame(frame);
    }
  }

  function frame(ts) {
    renderQueued = false;
    var now = typeof ts === "number" ? ts : window.performance.now();
    var dt = lastTs ? Math.min(0.05,
      Math.max(0.001, (now - lastTs) / 1000)) : 0.016;
    lastTs = now;
    var active = false;
    if (spinToggle.checked && !pointer) {
      goalYaw += 0.32 * dt;
      active = true;
    }
    var speed = 1 - Math.exp(-12 * dt);
    var dyaw = goalYaw - yaw;
    var dpitch = goalPitch - pitch;
    var dzoom = goalZoom - zoom;
    if (Math.abs(dyaw) > 0.0004 || Math.abs(dpitch) > 0.0004 ||
        Math.abs(dzoom) > 0.0004) {
      yaw += dyaw * speed;
      pitch += dpitch * speed;
      zoom += dzoom * speed;
      active = true;
    } else {
      yaw = goalYaw;
      pitch = goalPitch;
      zoom = goalZoom;
    }
    if (pulse > 0) {
      pulse = Math.max(0, pulse - dt * 2.6);
      if (pulse < 0.01) { pulse = 0; }
      active = true;
    }
    draw();
    if (active || spinToggle.checked) {
      requestRender();
    } else {
      lastTs = 0;
    }
  }

  canvas.addEventListener("pointerdown", function (e) {
    if (e.pointerType === "mouse" && e.button !== 0) { return; }
    clearPresetActive();
    tooltip.hidden = true;
    pointer = {
      id: e.pointerId,
      startX: e.clientX,
      startY: e.clientY,
      lastX: e.clientX,
      lastY: e.clientY,
      moved: false
    };
    if (canvas.setPointerCapture) {
      try { canvas.setPointerCapture(e.pointerId); } catch (err) {}
    }
    canvas.classList.add("dragging");
  });

  canvas.addEventListener("pointermove", function (e) {
    if (pointer && pointer.id !== e.pointerId) { return; }
    if (pointer) {
      var dx = e.clientX - pointer.lastX;
      var dy = e.clientY - pointer.lastY;
      if (Math.abs(e.clientX - pointer.startX) +
          Math.abs(e.clientY - pointer.startY) > 5) {
        pointer.moved = true;
      }
      if (pointer.moved) {
        goalYaw += dx * 0.009;
        goalPitch = clamp(goalPitch + dy * 0.006, -1.45, 1.45);
        requestRender();
      }
      pointer.lastX = e.clientX;
      pointer.lastY = e.clientY;
    } else {
      var hit = findNode(e.clientX, e.clientY);
      if (hit !== hoverId) {
        hoverId = hit;
        canvas.style.cursor = hit ? "pointer" : "grab";
        requestRender();
      }
      showTooltipFor(hit ? byId[hit] : null, e.clientX, e.clientY);
    }
  });

  function finishPointer(e) {
    if (!pointer || pointer.id !== e.pointerId) { return; }
    var wasClick = !pointer.moved;
    pointer = null;
    canvas.classList.remove("dragging");
    if (canvas.releasePointerCapture) {
      try { canvas.releasePointerCapture(e.pointerId); } catch (err) {}
    }
    if (wasClick) {
      selectNode(findNode(e.clientX, e.clientY));
    } else {
      requestRender();
    }
  }

  canvas.addEventListener("pointerup", finishPointer);
  canvas.addEventListener("pointercancel", function (e) {
    if (pointer && pointer.id === e.pointerId) {
      pointer = null;
      canvas.classList.remove("dragging");
      requestRender();
    }
  });
  canvas.addEventListener("pointerleave", function () {
    tooltip.hidden = true;
    if (hoverId !== null) {
      hoverId = null;
      canvas.style.cursor = "grab";
      requestRender();
    }
  });
  canvas.addEventListener("wheel", function (e) {
    e.preventDefault();
    clearPresetActive();
    goalZoom = clamp(goalZoom * Math.exp(-e.deltaY * 0.0012), 0.4, 3.4);
    requestRender();
  }, { passive: false });

  meshToggle.addEventListener("change", function () {
    updateStatus();
    requestRender();
  });
  spinToggle.addEventListener("change", function () {
    if (spinToggle.checked) { clearPresetActive(); }
    requestRender();
  });
  presetButtons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      applyPreset(btn.getAttribute("data-preset"));
    });
  });
  zoomInBtn.addEventListener("click", function () {
    clearPresetActive();
    goalZoom = clamp(goalZoom * 1.25, 0.4, 3.4);
    requestRender();
  });
  zoomOutBtn.addEventListener("click", function () {
    clearPresetActive();
    goalZoom = clamp(goalZoom / 1.25, 0.4, 3.4);
    requestRender();
  });
  subnetFilter.addEventListener("change", applyFilters);
  deviceFilter.addEventListener("change", applyFilters);
  scanFilter.addEventListener("change", applyFilters);
  clearFiltersBtn.addEventListener("click", resetAllFilters);
  searchInput.addEventListener("input", function () {
    setSearchMatches(searchInput.value);
  });
  searchInput.addEventListener("keydown", function (e) {
    if (e.key === "Enter") {
      e.preventDefault();
      if (searchMatches.length) { chooseSearchResult(searchMatches[0].id); }
    } else if (e.key === "Escape") {
      clearSearch();
    }
  });
  document.addEventListener("pointerdown", function (e) {
    if (searchWrap && !searchWrap.contains(e.target)) {
      searchResults.hidden = true;
    }
  });

  if (window.ResizeObserver) {
    new ResizeObserver(function () {
      resizeCanvas();
      requestRender();
    }).observe(canvasWrap);
  }
  window.addEventListener("resize", function () {
    resizeCanvas();
    requestRender();
  });

  subnetFilter.textContent = "";
  var allOption = document.createElement("option");
  allOption.value = "all";
  allOption.textContent = "All /24 groups";
  subnetFilter.appendChild(allOption);
  subnets.forEach(function (sn) {
    var option = document.createElement("option");
    option.value = sn.id;
    option.textContent = sn.label;
    subnetFilter.appendChild(option);
  });

  resizeCanvas();
  applyFilters();
})();
</script>
</body>
</html>
''')
    page = template.substitute(
        generated=html.escape(generated_at),
        device_count=str(device_count),
        subnet_count=str(subnet_count),
        open_count=str(open_count),
        cards=body,
        graph_json=graph_json,
    )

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


_HOST_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def validate_reference_url(reference):
    """Validate an optional http(s) reference URL; raise ValueError if bad."""
    reference = reference.strip()
    if not reference:
        return ""
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F
           for ch in reference):
        raise ValueError(
            "Reference URL must not contain spaces or control characters."
        )
    try:
        parsed = urlparse(reference)
        scheme = parsed.scheme.lower()
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError(
            "Reference URL must be a valid http:// or https:// URL."
        ) from exc
    if scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(
            "Reference URL must be a valid http:// or https:// URL."
        )

    # Reject empty/malformed credentials and an explicitly empty port.
    userinfo, at_sign, hostport = parsed.netloc.rpartition("@")
    if at_sign:
        if (not userinfo or "@" in userinfo or userinfo.startswith(":")
                or (":" in userinfo and userinfo.split(":", 1)[1] == "")):
            raise ValueError("Reference URL has invalid credentials.")
    if hostport.startswith("["):
        closing_bracket = hostport.find("]")
        if closing_bracket == -1:
            raise ValueError("Reference URL has an invalid host.")
        suffix = hostport[closing_bracket + 1:]
        if suffix == ":":
            raise ValueError("Reference URL has an empty port.")
        if suffix and not suffix.startswith(":"):
            raise ValueError("Reference URL has an invalid port.")
    elif hostport.endswith(":"):
        raise ValueError("Reference URL has an empty port.")
    if port is not None and not 0 < port <= 65535:
        raise ValueError("Reference URL port must be between 1 and 65535.")
    if not host:
        raise ValueError("Reference URL must include a hostname.")

    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    if not is_ip:
        host_no_dot = host[:-1] if host.endswith(".") else host
        if (not host_no_dot or host_no_dot.endswith(".")
                or ".." in host_no_dot):
            raise ValueError("Reference URL has an invalid hostname.")
        if re.fullmatch(r"[0-9.]+", host_no_dot):
            raise ValueError("Reference URL has an invalid IPv4 host.")
        try:
            ascii_host = host_no_dot.encode("idna").decode("ascii")
        except (UnicodeError, ValueError) as exc:
            raise ValueError("Reference URL has an invalid hostname.") from exc
        if len(ascii_host) > 253:
            raise ValueError("Reference URL hostname is too long.")
        labels = ascii_host.lower().split(".")
        if any(not _HOST_LABEL_RE.fullmatch(label) for label in labels):
            raise ValueError("Reference URL has an invalid hostname.")
    return reference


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
            reference = validate_reference_url(reference)
        except ValueError as exc:
            print(f"[ERROR] {exc}")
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
        for row in sorted(rows, key=lambda r: ip_sort_key(r["ip"])):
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
            elif input("Remove this asset record? (y/N): ").strip().lower() in ("y", "yes"):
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
            if input(prompt).strip().lower() not in ("y", "yes"):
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

_VERSION_KEY_RE = re.compile(r"^(?:(\d+):)?v?(\d+(?:\.\d+)*)(.*)$")
_VERSION_TOKEN_RE = re.compile(r"[a-z]+|\d+")
_PRERELEASE_WORDS = frozenset({
    "alpha", "beta", "rc", "pre", "preview", "dev", "devel",
    "snapshot", "nightly", "canary", "milestone",
})


def version_key(version):
    """Comparable key for dotted, prerelease and vendor versions.

    Returns None when the version does not start with a number or ends with
    only separators. Named prerelease labels (alpha, beta, rc, dev, ... and
    aN/bN forms) sort before the release. Numeric-only or vendor suffixes
    (for example -1, -150-generic, -2+deb12u1, 8.2p1, 1.0.0j) are treated as
    vendor revisions and sort after the release.
    """
    text = clean(version).casefold()
    match = _VERSION_KEY_RE.fullmatch(text)
    if not match:
        return None
    epoch = int(match.group(1)) if match.group(1) else 0
    parts = [int(part) for part in match.group(2).split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()

    raw_tail = match.group(3)
    before_plus, _, after_plus = raw_tail.partition("+")

    def _tokens(part):
        tokens = []
        for token in _VERSION_TOKEN_RE.findall(part):
            if token.isdigit():
                tokens.append((0, int(token)))
            else:
                tokens.append((1, token))
        return tokens

    release_tokens = _tokens(before_plus)
    build_tokens = _tokens(after_plus)
    if raw_tail and not (release_tokens or build_tokens):
        return None
    is_prerelease = False
    if release_tokens and release_tokens[0][0] == 1:
        first = release_tokens[0][1]
        if first in _PRERELEASE_WORDS:
            is_prerelease = True
        elif first in ("a", "b") and len(release_tokens) > 1:
            is_prerelease = True
    all_tokens = tuple(release_tokens + build_tokens)
    if is_prerelease:
        stage = 0
        suffix = all_tokens
    elif all_tokens:
        stage = 2
        suffix = all_tokens
    else:
        stage = 1
        suffix = ()
    return (epoch, tuple(parts), stage, suffix)


def lifecycle_report():
    with closing(connect_db()) as db:
        items = db.execute(
            "SELECT * FROM inventory ORDER BY device_ip, product").fetchall()
        rules = {}
        for row in db.execute(
                "SELECT * FROM lifecycle ORDER BY updated_at, product"):
            # Old databases may contain two rows that share a loose product
            # key. The most recently updated rule wins, deterministically.
            rules[product_key(row["product"])] = row

    highest = {}
    for item in items:
        key = version_key(item["version"])
        name = product_key(item["product"])
        if key is not None and (name not in highest or key > highest[name][0]):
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
        if current is not None and latest is not None:
            if current < latest:
                notes.append(f"OUTDATED (latest recorded {rule['latest_version']})")
            elif not notes:
                notes.append("current per local rule")
        elif current is None:
            if not notes:
                notes.append("UNKNOWN (version not comparable)")
        elif name in highest and current < highest[name][0]:
            notes.append(f"BEHIND other devices ({highest[name][1]})")
        elif rule:
            if not notes:
                notes.append("no latest version in local rule")
        elif not notes:
            notes.append("no local rule")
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
        if latest and version_key(latest) is None:
            print("Latest version must start with numbers "
                  "(for example 9.9.1, 9.9.1-rc.1 or 2.4.57-2).")
            return
        if eol:
            try:
                eol = datetime.strptime(eol, "%Y-%m-%d").date().isoformat()
            except ValueError:
                print("Invalid date.")
                return
        with closing(connect_db()) as db, db:
            existing = db.execute("SELECT product FROM lifecycle").fetchall()
            for row in existing:
                if product_key(row["product"]) == product_key(product):
                    db.execute("DELETE FROM lifecycle WHERE product=?",
                               (row["product"],))
            db.execute(
                "INSERT INTO lifecycle (product, latest_version, eol_date, "
                "updated_at) VALUES (?, ?, ?, ?)",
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
    has_software_duplicates = False
    for (ip_text, _), rows in software.items():
        if len(rows) < 2:
            continue
        has_software_duplicates = True
        versions = {version_key(r["version"]) or norm(r["version"]) for r in rows}
        kind = "Likely duplicate" if len(versions) == 1 else "Version conflict/multiple"
        listing = ", ".join(
            f"#{r['id']} {r['product']} {r['version']}" for r in rows)
        results.append(f"{kind} on {ip_text}: {listing}")

    has_shared_conflicts = False
    for column, label in (("mac", "MAC"), ("hostname", "hostname")):
        groups = {}
        for device in devices:
            if device[column]:
                entry = groups.setdefault(norm(device[column]), [device[column], []])
                entry[1].append(device["ip"])
        for stored_value, ips in groups.values():
            if len(ips) > 1:
                has_shared_conflicts = True
                ordered = ", ".join(sorted(ips, key=ip_sort_key))
                results.append(f"Shared {label} {stored_value}: {ordered}")

    print("\n[GAT-DUPLICATE] Review")
    for line in results:
        print(f"  {line}")
    if not results:
        print("  No duplicates or conflicts found.")
    else:
        if has_software_duplicates:
            print("  Verify before removing anything (menu 12, option 4).")
        if has_shared_conflicts:
            print("  Shared MAC/hostname entries need manual verification; "
                  "do not delete them blindly.")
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
    records = [{f: row[f] or "" for f in EXPORT_FIELDS} for row in rows]
    records.sort(key=lambda r: (ip_sort_key(r["ip"]), norm(r["product"])))
    return records


def csv_safe(value):
    """Stop spreadsheets from running a cell as a formula."""
    text = str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r")):
        return "'" + text
    return text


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
[1]  IP Scanner + automatic 3D Network Map
[2]  Network Map only (passive discovery + reverse DNS, 3D tree)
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
        help="Read the neighbor cache, resolve names via reverse DNS "
             "(may send DNS queries), rebuild the network map, and exit."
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
            if map_only() is None:
                sys.exit(1)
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
    except sqlite3.Error as exc:
        log_error("Database operation failed", exc)
        print(f"[FATAL] Database operation failed: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
