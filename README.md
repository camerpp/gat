# GREY AREA TEAM (GAT) 1.8

**A single-file, defensive network inventory and auditing toolkit.**

GAT brings together common TCP port checks, passive local-device
discovery, a local software and vulnerability inventory, lifecycle
review, duplicate detection, reporting, and historical change tracking.

> **Authorization:** Use GAT only on systems and networks you own or are
> explicitly authorized to assess.

## Features

  -----------------------------------------------------------------------
  Module                              What it does
  ----------------------------------- -----------------------------------
  **GAT-PORTCHECK**                   Checks a single IPv4 target against
                                      a fixed list of common TCP ports
                                      and saves a JSON scan report.

  **GAT-LANMAP**                      Reads the computer's local
                                      neighbor/ARP cache, performs
                                      reverse DNS lookups, records
                                      discovered devices, and generates
                                      an interactive offline 3D tree map.

  **GAT-VULNDB**                      Stores vulnerability records
                                      entered and maintained locally by
                                      the user.

  **GAT-ASSET**                       Stores device names, owners, and
                                      descriptions.

  **GAT-SOFTWARE**                    Tracks installed software names and
                                      versions by device IPv4 address.

  **GAT-LIFECYCLE**                   Reviews software versions against
                                      locally entered latest-version and
                                      end-of-life rules; also flags stale
                                      inventory records.

  **GAT-DUPLICATE**                   Identifies likely duplicate
                                      software records, version
                                      conflicts, and shared MAC/hostname
                                      values for manual review.

  **GAT-EXPORT**                      Exports the combined inventory to
                                      CSV, JSON, or HTML.

  **GAT-TIMELINE**                    Displays recorded device, asset,
                                      software, MAC, hostname, and
                                      scan-port changes.

  **Dashboard and history**           Summarizes devices, inventory,
                                      local vulnerability records,
                                      potential findings, scans, and
                                      timeline activity.
  -----------------------------------------------------------------------

GAT uses Python's standard library and SQLite. It does not require a
third-party scanning package, cloud service, API key, or external
JavaScript library for the generated map.

## Requirements

-   Python 3.13.
-   An operating system with Python's standard library.
-   Permission to run the program and write files in its directory.

GAT is designed as a single Python file. No `pip install` step is
required by the application itself.

## Installation and launch

1.  Download or clone the GAT project.
2.  Keep the Python script named **`Gat.py`** (capital **G**).
3.  Open a terminal in the directory containing `Gat.py`.
4.  Run:

``` bash
python Gat.py
```

On Windows, if `python` does not point to Python 3.13, you can use the
Python launcher:

``` powershell
py -3.13 Gat.py
```

On first launch, GAT creates its working folders and initializes its
SQLite database automatically.

## Main menu

  -----------------------------------------------------------------------
                                    Option Action
  ---------------------------------------- ------------------------------
                                       `1` IP Scanner + automatic 3D
                                           Network Map

                                       `2` Network Map only (passive
                                           discovery + reverse DNS, 3D
                                           tree)

                                       `3` Add local vulnerability record

                                       `4` Add software inventory entry

                                       `5` Audit inventory against local
                                           vulnerability records, then
                                           show findings

                                       `6` Security Dashboard

                                       `7` Scan History

                                       `8` View local vulnerability
                                           records

                                       `9` View inventory and findings

                                      `10` Export findings to JSON

                                      `11` GAT-ASSET: names, owners,
                                           descriptions

                                      `12` GAT-SOFTWARE: installed
                                           software and versions

                                      `13` GAT-LIFECYCLE: outdated
                                           software review and local
                                           product rules

                                      `14` GAT-DUPLICATE: duplicate and
                                           conflict review

                                      `15` GAT-EXPORT: CSV, JSON, HTML,
                                           or all formats

                                      `16` GAT-TIMELINE: device history

                                       `0` Exit
  -----------------------------------------------------------------------

### Typical workflow

1.  Start GAT and use option `1` for an authorized single-address
    common-port check followed by passive neighbor discovery and map
    generation, or option `2` to refresh the map using passive discovery
    only.
2.  Add device software records with option `4` or through GAT-SOFTWARE.
3.  Add trusted, manually verified vulnerability records with option
    `3`.
4.  Run option `5` to compare inventory against those local records.
5.  Add asset names and ownership details through GAT-ASSET.
6.  Maintain local latest-version and end-of-life rules through
    GAT-LIFECYCLE.
7.  Review duplicates, export inventory, and inspect the timeline as
    needed.

The vulnerability database is local and manually maintained; GAT does
not download vulnerability feeds.

## Command-line options

The command-line modes are mutually exclusive.

  -----------------------------------------------------------------------
  Command                             Description
  ----------------------------------- -----------------------------------
  `python Gat.py --help`              Display command-line help.

  `python Gat.py --version`           Display the GAT version.

  `python Gat.py --ip 192.168.1.10`   Ask for authorization, check the
                                      specified IPv4 target, refresh
                                      passive neighbor discovery, and
                                      attempt to generate the map.

  `python Gat.py --map`               Refresh passive neighbor discovery,
                                      perform reverse DNS lookups,
                                      rebuild the map, and exit.

  `python Gat.py --audit`             Audit software inventory against
                                      local vulnerability records and
                                      display findings.

  `python Gat.py --lifecycle`         Review software lifecycle records.

  `python Gat.py --duplicates`        Report likely duplicates and
                                      conflicts.

  `python Gat.py --export csv`        Export inventory as CSV.

  `python Gat.py --export json`       Export inventory as JSON.

  `python Gat.py --export html`       Export inventory as HTML.

  `python Gat.py --timeline`          Show recent timeline events.
  -----------------------------------------------------------------------

Example:

``` powershell
python Gat.py --ip 192.168.1.10
python Gat.py --map
python Gat.py --audit
python Gat.py --lifecycle
python Gat.py --duplicates
python Gat.py --export csv
python Gat.py --timeline
```

For `--ip`, GAT asks you to confirm that you own or are authorized to
assess the target. The same authorization requirement applies when using
the interactive scanner.

## GAT-PORTCHECK: scan scope and interpretation

GAT-PORTCHECK accepts one IPv4 address and checks a fixed set of **13
common TCP ports**:

    Port Service
  ------ ------------
      21 FTP
      22 SSH
      25 SMTP
      53 DNS
      80 HTTP
     110 POP3
     143 IMAP
     443 HTTPS
     445 SMB
    3306 MySQL
    3389 RDP
    5432 PostgreSQL
    8080 HTTP-ALT

This is a limited common-port check, not a full port scan or
vulnerability test. GAT uses a short initial connection timeout and one
slower retry for undetermined results.

-   **Open:** the TCP connection succeeded.
-   **Not open:** the connection was refused/reset.
-   **Undetermined:** the check did not produce a definite result;
    filtering, timeouts, or network conditions may be involved.

If every checked port is undetermined, GAT records that no checked
common port gave a definite answer. This does not prove that the host is
offline.

> **A port not listed as open is not confirmed vulnerable or secure.**

## GAT-LANMAP: passive discovery and 3D tree

GAT-LANMAP reads the local operating system's neighbor/ARP cache. It
does **not** actively probe the LAN to discover devices.

The discovery implementation uses the available local neighbor-table
source, including `/proc/net/arp`, `ip neigh`, or `arp -a` depending on
the operating system and available commands. It records cached IPv4/MAC
observations and attempts reverse DNS lookups for discovered IPv4
addresses.

**Privacy note:** Reverse DNS lookups can send DNS queries to the
resolver configured on the computer. Passive neighbor-table reading
itself does not send discovery probes.

The generated map is saved to:

``` text
results/network_map.html
```

Open that HTML file in a browser. The map is self-contained and works
offline after it has been generated.

### Map features

-   Interactive 3D-style tree: GAT root → logical IPv4 `/24` groups →
    observed devices.
-   Drag to rotate; mouse wheel and on-page controls to zoom.
-   Top, Front, Side, and Default camera presets.
-   Search for devices and filter by subnet, device, and scan status.
-   Select nodes and inspect device details.
-   Highlight a selected subnet and show illustrative links.
-   Optional full-mesh visualization, plus statistics, tooltips, and
    mobile controls.

**Topology limitation:** `/24` groups are logical groupings based on
IPv4 address prefixes. Tree, one-to-all, and mesh lines are illustrative
visualization links. GAT does not measure or claim physical network
connections or physical topology.

## Inventory, vulnerability records, and findings

GAT stores software inventory records by device IPv4 address, product
name, and version. Vulnerability records are entered locally and include
a reference identifier, product, affected version, severity, summary,
and optional reference URL.

The audit compares **exact product and version values** (with case and
surrounding/internal whitespace normalized). A match creates a
**potential finding** for manual review.

-   GAT does not establish that a product is exploitable.
-   GAT does not automatically fetch or update vulnerability
    information.
-   The accuracy and freshness of results depend on the records entered
    by the user.
-   Verify findings against trusted vendor advisories and other
    authoritative sources.

Findings can be viewed in the application and exported to JSON using
menu option `10`.

## Asset, software, lifecycle, and duplicate management

### GAT-ASSET

Associate a device IPv4 address with a name, owner, and description.
Existing values can be updated or cleared.

### GAT-SOFTWARE

List/search, add, update/confirm, and remove installed-software records.
After changing software inventory, run the audit again to refresh
potential findings.

### GAT-LIFECYCLE

Create local rules containing a product's latest version and/or
end-of-life date. Lifecycle review can identify:

-   Installed versions behind a locally recorded latest version.
-   End-of-life dates that have passed.
-   Versions behind comparable records on other devices.
-   Records older than 180 days without confirmation.
-   Missing local rules or versions that cannot be compared.

Lifecycle results depend on the local rules and recorded inventory. They
are not a live vendor update service.

### GAT-DUPLICATE

Reports likely duplicate software entries, multiple-version conflicts,
and shared MAC or hostname values. It is a review tool: it does not
automatically delete records. Verify the devices and records before
making changes.

## Exports, reports, and local data

GAT creates these folders beside `Gat.py`:

``` text
GAT project/
├── Gat.py
├── data/
│   └── gat_security.db
├── logs/
│   ├── scan.log
│   └── error.log
└── results/
    ├── network_map.html
    └── reports/
        ├── scan_*.json
        ├── audit_*.json
        └── inventory export files
```

The exact files present depend on which features have been used.

-   **SQLite database:** `data/gat_security.db` stores devices, scans,
    software inventory, vulnerability records, findings, assets,
    lifecycle rules, and timeline events.
-   **Logs:** `logs/scan.log` and `logs/error.log` use rotating log
    files.
-   **Scan reports:** JSON reports are written under `results/reports/`.
-   **Findings report:** menu option `10` exports findings to JSON under
    `results/reports/`.
-   **Network map:** `results/network_map.html`.
-   **Inventory exports:** GAT-EXPORT writes CSV, JSON, or HTML
    inventory exports under the results area.

GAT uses atomic file-writing patterns for generated reports and map
output. SQLite uses a busy timeout and attempts write-ahead logging
(WAL), with a fallback if WAL is unavailable.

### Database upgrades and backups

GAT tracks its SQLite schema using `PRAGMA user_version`. Pending schema
migrations run transactionally. Before an existing database is migrated,
GAT attempts to create a pre-migration backup in `data/`. A failed
migration is rolled back.

Keep your own backups of the entire GAT data directory before making
major changes or moving to a new release.

## Security and limitations

-   Use only on systems and networks you own or are explicitly
    authorized to assess.
-   GAT-PORTCHECK checks only the listed common TCP ports on one IPv4
    target.
-   GAT-LANMAP reads the local neighbor/ARP cache; it does not probe the
    LAN.
-   Reverse DNS lookups may send DNS queries to configured resolvers.
-   Vulnerability records and lifecycle rules are local user-maintained
    data.
-   Exact-match findings are leads for manual verification, not proof of
    exploitability.
-   Duplicate reports do not automatically remove records.
-   The 3D tree is a logical visualization, not a measured physical
    network topology.
-   GAT is independent software and is not affiliated with, endorsed by,
    or sponsored by the Nmap Project or another network-scanning vendor.
    It does not include, link to, or wrap third-party scanning software.

## Version 1.8 notes

GAT 1.8 is a bugfix release over 1.7. Existing menu numbers and options
remain unchanged.

Highlights include:

-   Upgraded offline 3D map with improved node shading, subnet spacing,
    camera motion, view presets, search, filters, subnet highlighting,
    statistics, tooltips, and mobile controls.
-   More reliable neighbor parsing and fallback from `ip neigh` to
    `arp -a` where applicable.
-   Improved duplicate review display and ordering.
-   CSV formula-injection hardening for cells with leading spaces before
    formula characters.
-   Safer reverse-DNS semaphore handling if thread creation fails.
-   Consistent lifecycle-rule identity and clearer lifecycle review
    statuses.
-   Asset-change timeline events now include description changes; the
    trigger is recreated for existing 1.7 databases.
-   Asset/software removal prompts accept `yes` as well as `y`.
-   `--map` and database errors return clean failure status instead of
    an uncaught traceback.
-   Transactional, versioned schema migrations with an atomic
    pre-migration backup.
-   Improved lifecycle version comparison for epochs, prereleases, build
    suffixes, and vendor revisions.
-   Stricter validation of optional reference URLs.
-   Regression tests are included in `tests/test_gat.py`.

Earlier release notes are recorded in the source file's module header.

## Testing

The project source notes that regression tests are included at:

``` text
tests/test_gat.py
```

Run the project's test suite using the test instructions supplied with
the repository. Do not treat a successful application launch as proof
that every feature or platform path has been tested.

## License

MIT License

Copyright (c) 2026 camerpp

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
