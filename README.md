## What's New in 1.4

### Fixes

* **Encoding-safe discovery:** `arp -a` / `ip neigh` output is decoded with `errors="replace"`; localized Windows/macOS headers with odd bytes no longer raise an uncaught `UnicodeDecodeError` and abort discovery.
* **Empty `/proc/net/arp` fallback:** An empty `/proc/net/arp` followed by a missing/failing `ip` command no longer prints a misleading "could not read neighbor table" error; it is treated as an empty table.
* **Reverse DNS crash guard:** The reverse DNS worker catches every exception (e.g. `UnicodeError` on malformed PTR names) instead of dumping a thread traceback.
* **Accurate no-response tracking:** A scan that got no answer at all is recorded as `no_response`; the network map shows "no response" instead of the misleading "none found".
* **Monotonic scan timing:** Scan duration uses `time.monotonic()` so system clock changes can't corrupt timing.
* **Map crash guard:** Malformed scan rows can no longer crash map generation.
* **Reference URL validation:** Malformed URLs (e.g. `http://[abc`) are rejected cleanly.
* **Exclusive CLI flags:** `--ip` / `--map` / `--audit` are mutually exclusive instead of silently ignoring extra flags.
* **Clean startup failures:** Unwritable folder or corrupt/locked DB exits with a clear message and exit code `1` instead of a traceback.
* **Temp-file cleanup:** A failed map write no longer leaves a stale `.tmp` file behind.

### Upgrades

* The audit now prints its findings; findings and the dashboard are sorted Critical to Low.
* New menu options: `[9]` view inventory and findings, `[10]` export findings to JSON. Exit is now `[0]` (`q` also works).
* Network map cards show open ports from each device's latest scan.
* A scan where no port answered now warns that the host may be offline or fully filtered, and records `no_response` in the report.
* New CLI flags: `--map`, `--audit`, `--version`.
* CVE IDs are checked against the `CVE-YYYY-NNNN` format (other reference IDs are still accepted).
* Neighbor-table parsing is now its own function (`parse_neighbor_lines`) so it can be tested.