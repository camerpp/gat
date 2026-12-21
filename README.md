# GREY AREA TEAM (GAT) 1.7

**A single-file defensive network inventory and auditing toolkit.**

GAT is a Python-based toolkit for network inventory, passive device discovery, local vulnerability-record management, software tracking, and security auditing.

It is designed to help organize and review information about systems and devices you own or are explicitly authorized to assess.

- **Version:** 1.7
- **Language:** Python
- **Compatibility:** Python 3.13+
- **Dependencies:** Python standard library only
- **Architecture:** Single-file application
- **Operation:** Offline by design

---

## Features

| Module | Description |
|---|---|
| GAT-PORTCHECK | Checks common TCP ports on a single IPv4 target. |
| GAT-LANMAP | Passive neighbor-table discovery and HTML network map. |
| GAT-VULNDB | Manages locally maintained vulnerability records. |
| GAT-ASSET | Stores device names, owners, and descriptions. |
| GAT-SOFTWARE | Tracks installed software and versions. |
| GAT-LIFECYCLE | Tracks outdated, end-of-life, and stale software records. |
| GAT-DUPLICATE | Detects duplicate and conflicting inventory records. |
| GAT-EXPORT | Exports inventory to CSV, JSON, and HTML. |
| GAT-TIMELINE | Displays historical device changes. |

Additional features:

- Security dashboard
- Scan history
- Findings view and JSON export
- Local SQLite database
- Rotating logs
- JSON scan reports
- Exact product/version inventory correlation
- Atomic JSON report writing
- Database backup before the 1.7 upgrade

---

## What's new in 1.7

### New modules

GAT 1.7 introduces six additional modules:

- GAT-ASSET
- GAT-SOFTWARE
- GAT-LIFECYCLE
- GAT-DUPLICATE
- GAT-EXPORT
- GAT-TIMELINE

These are available through menu options 11–16.

### Smarter detection

- Undetermined ports receive one slower retry.
- Scans report detected port changes.
- Network discovery warns when a device's MAC address changes.

### Reliability improvements

- The existing database is backed up once before the 1.7 upgrade.
- JSON reports are written atomically.
- Repeated identical audit findings are no longer added unnecessarily.
- Existing menu numbers and options remain unchanged.

---

## Version history

### 1.7 — Feature expansion and reliability

- Added six inventory and tracking modules.
- Added port-change reporting.
- Added one slower retry for undetermined ports.
- Added MAC-address change warnings.
- Added database backup before migration.
- Added atomic JSON report writing.
- Improved duplicate audit-finding handling.

### 1.6 — Stability and concurrency

- Added SQLite `busy_timeout=10000`.
- Enabled SQLite WAL mode with fallback handling.
- Bounded concurrent reverse-DNS operations.
- Clarified `no_response` output to explain that checked common ports were undetermined.

### 1.5 — Bug fixes

- Replaced fixed temporary map filenames with unique temporary files.
- Added microseconds to scan and findings report filenames.
- Separated general IPv4 validation from the argparse adapter.
- Improved vulnerability reference URL display.
- Improved handling of empty neighbor discovery results.
- Improved MAC-address matching in neighbor-table parsing.

### 1.4 — Reliability improvements

- Improved decoding of ARP and neighbor-table output.
- Added fallback handling for empty ARP results.
- Improved reverse-DNS exception handling.
- Improved no-response reporting.
- Used monotonic timing for scan duration.
- Added malformed map-row handling.
- Improved URL validation.
- Added mutually exclusive command-line modes.
- Improved startup error handling and temporary-file cleanup.
- Sorted audit findings by severity.
- Added network map and audit command-line options.
- Added CVE ID format validation.
- Separated neighbor-line parsing for testing.

---

## Requirements

- Windows, Linux, or macOS with compatible Python support.
- Python 3.13 or newer.
- Standard Python installation.
- Appropriate authorization for any network assessment.

No third-party Python packages are required.

---

## Installation

Download or clone the repository:

```bash
git clone https://github.com/camerpp/gat.git
```

Open the project directory:

```bash
cd Gat
```

Run GAT:

```bash
python Gat.py
```

**Filename note:** The script is named `Gat.py`. Keep the uppercase `G` when running it.

---

## Usage

### Interactive menu

```bash
python Gat.py
```

### Command-line options

| Command | Description |
|---|---|
| `python Gat.py` | Opens the interactive menu. |
| `python Gat.py --ip 192.168.1.10` | Requests authorization confirmation before scanning one IPv4 target. |
| `python Gat.py --map` | Performs passive neighbor-cache discovery and rebuilds the network map. |
| `python Gat.py --audit` | Audits inventory against local vulnerability records. |
| `python Gat.py --lifecycle` | Reviews software lifecycle records. |
| `python Gat.py --duplicates` | Checks for duplicate or conflicting inventory records. |
| `python Gat.py --export csv` | Exports inventory as CSV. |
| `python Gat.py --export json` | Exports inventory as JSON. |
| `python Gat.py --export html` | Exports inventory as HTML. |
| `python Gat.py --timeline` | Displays device change history. |
| `python Gat.py --version` | Displays the current version. |

---

## Interactive menu

The GAT 1.7 menu contains:

```text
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
[11] GAT-ASSET
[12] GAT-SOFTWARE
[13] GAT-LIFECYCLE
[14] GAT-DUPLICATE
[15] GAT-EXPORT
[16] GAT-TIMELINE
[0]  Exit
```

---

## Inventory and auditing

GAT maintains local records for devices, software, vulnerabilities, and audit findings.

Inventory correlation uses exact product/version matches. Vulnerability records are maintained locally, so the quality and completeness of the results depend on the records entered by the user.

GAT does not automatically establish that a device or software installation is vulnerable simply because a port is open.

**Important:** A port not listed as open is not confirmed vulnerable or secure.

### GAT-DUPLICATE

Identifies duplicate or conflicting inventory records. It reports potential issues for review and does not automatically delete records.

### GAT-LIFECYCLE

Tracks software lifecycle information using locally maintained records, including latest-version information and end-of-life dates.

### GAT-TIMELINE

Displays recorded device changes. Historical tracking begins with version 1.7; older changes are not retroactively reconstructed.

---

## Export formats

GAT-EXPORT supports:

- CSV
- JSON
- HTML

CSV output includes protection against spreadsheet formula execution. Export files are written to the reports directory.

---

## Safety and intended use

GAT is intended for defensive inventory and auditing.

- Only assess systems and networks you own or have explicit permission to assess.
- Do not interpret an undetermined port as proof of security or vulnerability.
- Verify local vulnerability records before acting on findings.
- Review duplicate and lifecycle results manually.
- GAT is an inventory and auditing tool, not a guarantee of security.

---

## AI assistance and development

GAT is an independently developed project.

The human developer directed the project's concept, architecture, scope, menu and command-line design, safety boundaries, testing, and final review.

AI tools, including OpenAI, Gemini, DeepSeek, and Claude, assisted with code generation, refactoring, debugging, optimization, and code review.

AI-generated suggestions are not assumed to be correct. Code and findings require human review and testing.

GAT does not use AI APIs, cloud services, or external AI telemetry at runtime.

---

## Project

**GREY AREA TEAM (GAT)**

GitHub: https://github.com/camerpp/gat

**GAT 1.7 — Defensive inventory. Local records. Human review.**
