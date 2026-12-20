# GREY AREA TEAM (GAT) 1.6

Single-file defensive network inventory and auditing toolkit. Standard library only, offline by design.

> **Ethical Scope:** Use only on systems and networks you own or are explicitly authorized to assess.

GAT is an independent project. It is not affiliated with, endorsed by, or sponsored by the Nmap Project or any other network-scanning vendor. GAT does not include, link to, or wrap any third-party scanning software.

## Features

- **GAT-PORTCHECK:** Single IPv4 target, common TCP port checks, JSON reports.
- **GAT-LANMAP:** Passive OS neighbor-table discovery and HTML network map.
- **GAT-VULNDB:** Local, manually maintained vulnerability records.
- **Inventory correlation:** Exact product/version matches only (informational leads, not proof of exploitability).
- **Dashboard & history:** Severity-sorted findings, scan history, JSON export, and rotating logs.

## What's New in 1.6

Minimal patch over 1.5 (0.1 bump; database schema, JSON keys, CLI flags, and project layout unchanged).

### Fixes
- **SQLite concurrency hardening:** `connect_db()` sets `PRAGMA busy_timeout=10000` and enables `PRAGMA journal_mode=WAL` (falling back to the default journal mode on `sqlite3.OperationalError` if unsupported by the filesystem) to reduce locking during simultaneous local reads/writes.
- **Bounded reverse DNS threads:** `safe_reverse_dns()` limits concurrent in-flight daemon threads with a `threading.BoundedSemaphore(16)`, returning `None` immediately when exhausted so repeated DNS timeouts can't pile up threads indefinitely.
- **Clearer `no_response` wording:** Scan warnings, the HTML map, dashboard, and scan history now explicitly state that all checked common ports were undetermined (filtered or offline) rather than implying the entire host failed to respond. The `no_response` DB column name and JSON key remain unchanged.

## What's New in 1.5

Bugfix patch over 1.4 (0.1 bump; schema, CLI flags, and project layout unchanged).

### Fixes
- **Collision-safe map writes:** `generate_map()` writes to a unique `tempfile.NamedTemporaryFile` (closed before replacing) instead of a fixed `.tmp` filename, preventing races between concurrent runs while cleaning up on `OSError`.
- **Unique report timestamps:** Scan and findings JSON report filenames include microseconds (`%Y%m%d_%H%M%S_%f`) to avoid overwrites within the same second.
- **Decoupled IPv4 validation:** `validate_ipv4()` now raises `ValueError` for general callers, with a dedicated `argparse_ipv4()` adapter for `--ip`.
- **Surfaced stored fields:** `show_vulnerabilities()` displays stored `reference_url` values when present; `show_history()` and `show_dashboard()` surface scans marked `no_response`.
- **Empty neighbor guard:** `discover_neighbors()` skips creating a `ThreadPoolExecutor` when no neighbor entries are found.
- **Tighter MAC matching:** `parse_neighbor_lines()` searches for MAC tokens starting after the matched IP (`pos=ip_match.end()`).

## What's New in 1.4

### Fixes
- **Encoding-safe discovery:** `arp -a` / `ip neigh` output is decoded with `errors="replace"`; localized Windows/macOS headers with odd bytes no longer raise an uncaught `UnicodeDecodeError` and abort discovery.
- **Empty `/proc/net/arp` fallback:** An empty `/proc/net/arp` followed by a missing/failing `ip` command no longer prints a misleading "could not read neighbor table" error; it is treated as an empty table.
- **Reverse DNS crash guard:** The reverse DNS worker catches every exception (e.g. `UnicodeError` on malformed PTR names) instead of dumping a thread traceback.
- **Accurate no-response tracking:** A scan that got no answer at all is recorded as `no_response`; the network map shows "no response" instead of the misleading "none found".
- **Monotonic scan timing:** Scan duration uses `time.monotonic()` so system clock changes can't corrupt timing.
- **Map crash guard:** Malformed scan rows can no longer crash map generation.
- **Reference URL validation:** Malformed URLs (e.g. `http://[abc`) are rejected cleanly.
- **Exclusive CLI flags:** `--ip` / `--map` / `--audit` are mutually exclusive instead of silently ignoring extra flags.
- **Clean startup failures:** Unwritable folder or corrupt/locked DB exits with a clear message and exit code `1` instead of a traceback.
- **Temp-file cleanup:** A failed map write no longer leaves a stale `.tmp` file behind.

### Upgrades
- The audit now prints its findings; findings and the dashboard are sorted Critical to Low.
- New menu options: `[9]` view inventory and findings, `[10]` export findings to JSON. Exit is now `[0]` (`q` also works).
- Network map cards show open ports from each device's latest scan.
- A scan where no port answered now warns that the host may be offline or fully filtered, and records `no_response` in the report.
- New CLI flags: `--map`, `--audit`, `--version`.
- CVE IDs are checked against the `CVE-YYYY-NNNN` format (other reference IDs are still accepted).
- Neighbor-table parsing is now its own function (`parse_neighbor_lines`) so it can be tested.

## AI Disclosure & Disclaimer

- **Human author role:** Concept, architecture, scope, menu/CLI design, safety rules, authorization gates, testing, and final review were designed and directed by the human author.
- **AI assistance:** Code generation, refactoring, bug auditing, and optimization were assisted by AI models (OpenAI, Gemini, DeepSeek, and Claude).
- **Human accountability:** All functionality is locally reviewed, tested, and run at the user's discretion. AI-assisted code is not treated as infallible: outputs from this tool are informational leads for manual verification, not proof of vulnerability or exploitability.
- **Offline by design:** GAT does not call AI APIs, cloud services, or external telemetry at runtime. It is a standalone Python standard-library script.
- **Ethical scope:** Use only on systems and networks you own or are explicitly authorized to assess.

## Usage

Requires Python 3.13+ (standard library only; no `pip install` needed).

> **Warning:** Older Python versions are not officially supported and may not work properly due to differences in standard library behavior and language features (for example, `str.casefold`, `from __future__ import annotations`, `missing_ok=True`, and `TimeoutError` handling).

```bash
# Scan one authorized IPv4 target, then update the passive network map
python Gat.py --ip 127.0.0.1

# Read the OS neighbor cache, rebuild the network map, and exit
python Gat.py --map

# Audit saved inventory against local vulnerability records, then exit
python Gat.py --audit

# Print the version
python Gat.py --version

# Start the interactive menu
python Gat.py

