# GREY AREA TEAM (GAT) 1.4
## AI Disclosure
Concept, architecture, scope, and testing by me.
Code assistance and refactoring by AI (OpenAI, Gemini, DeepSeek, Claude).

Single-file defensive network inventory and auditing toolkit built with the Python standard library only (Python 3.13+).

## Features

* **GAT-PORTCHECK** -- common TCP port checks for a single IPv4 target with timestamped JSON reports
* **GAT-LANMAP** -- passive OS neighbor/ARP cache discovery and self-contained HTML network map (cards include open ports from the latest scan)
* **GAT-VULNDB** -- local manually maintained vulnerability records (SQLite)
* **Inventory correlation** -- exact product and version matches only
* Dashboard, scan history, findings view and JSON export, rotating logs

## What's New in 1.3

### Bug fixes

* **macOS MAC parsing:** `arp -a` prints MACs without leading zeros (e.g. `0:1b:63:84:45:e6`); these devices were silently dropped. MACs are now parsed leniently and zero-padded.
* **Empty `/proc/net/arp`:** in containers and some VMs the file exists but is empty. GAT now falls back to `ip neigh`.
* **Matching:** product and version comparison now ignores case and extra whitespace, so `Apache  HTTPD` matches `apache httpd`. Inputs are cleaned when saved.
* **Reference URL:** an empty optional URL is stored as NULL instead of an empty string.
* **Scan targets:** unspecified (`0.0.0.0`), multicast and broadcast addresses are rejected.
* **Robustness:** stderr is UTF-8 safe, SQLite waits on a locked database instead of failing immediately, and `log()` tolerates unknown level names.
* **Faster discovery:** reverse DNS for neighbors now runs in parallel instead of one at a time.
1.4 changes (patch release over 1.3):
* - FIX: `arp -a` / `ip neigh` output is decoded with errors="replace"; a
*  localized Windows/macOS header with odd bytes used to raise an uncaught
* **UnicodeDecodeError and abort discovery.
* FIX: an empty /proc/net/arp followed by a missing/failing `ip` command no
* longer prints a misleading "could not read neighbor table" error; it is
*   treated as an empty table.
* FIX: reverse DNS worker catches every exception (e.g. UnicodeError on
* malformed PTR names) instead of dumping a thread traceback.
* FIX: a scan that got no answer at all is now recorded as such; the network
* map shows "no response" instead of the misleading "none found".
* FIX: scan duration uses a monotonic clock (immune to clock changes).
* FIX: malformed scan rows can no longer crash map generation.
* FIX: a malformed reference URL (e.g. "http://[abc") is rejected cleanly.
* FIX: --ip / --map / --audit are mutually exclusive (previously the extra
* flags were silently ignored).
* FIX: startup failures (unwritable folder, corrupt/locked DB) give a clear
* message and exit code 1 instead of a traceback.
* FIX: a failed map write no longer leaves a stale .tmp file behind.
### Upgrades

* The audit now prints its findings; findings and the dashboard are sorted Critical to Low.
* New menu options: `[9]` view inventory and findings, `[10]` export findings to JSON. Exit is now `[0]` (`q` also works).
* Network map cards show open ports from each device's latest scan.
* A scan where no port answered now warns that the host may be offline or fully filtered, and records `no_response` in the report.
* New CLI flags: `--map`, `--audit`, `--version`.
* CVE IDs are checked against the `CVE-YYYY-NNNN` format (other reference IDs are still accepted).
* Neighbor-table parsing is now its own function (`parse_neighbor_lines`) so it can be tested.

## Ethical Use / Disclaimer

This tool is intended for educational and defensive purposes only, on systems and networks you own or are explicitly authorized to assess. It performs common-port checks and reads only the local OS neighbor cache. It does not brute-force, exploit, crawl, or submit forms.

GAT is an independent project. It is not affiliated with, endorsed by, or sponsored by the Nmap Project or any other network-scanning vendor. GAT does not include, link to, or wrap any third-party scanning software; all functionality is implemented with the Python standard library.

## Usage

```
python Gat.py --ip 127.0.0.1    # scan one authorized IPv4 target, then update the map
python Gat.py --map             # read the neighbor cache, rebuild the map, exit
python Gat.py --audit           # audit inventory against local records, exit
python Gat.py --version         # print the version
python Gat.py                   # interactive menu
```
