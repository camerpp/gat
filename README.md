# GREY AREA TEAM (GAT) 1.0

Single-file defensive network inventory and auditing toolkit built with the Python
standard library only (Python 3.13+).

## Features
- **GAT-PORTCHECK** -- common TCP port checks for a single IPv4 target with
  timestamped JSON reports
- **GAT-LANMAP** -- passive OS neighbor/ARP cache discovery and self-contained
  HTML network map
- **GAT-VULNDB** -- local manually maintained vulnerability records (SQLite)
- **Inventory correlation** -- exact product and version matches only
- **Dashboard, scan history, rotating logs**

## Ethical Use / Disclaimer
This tool is intended for **educational and defensive purposes only**, on systems
and networks you own or are explicitly authorized to assess. It performs
common-port checks and reads only the local OS neighbor cache. It does not
brute-force, exploit, crawl, or submit forms.

GAT is an independent project. It is **not affiliated with, endorsed by, or
sponsored by** the Nmap Project or any other network-scanning vendor. GAT does
not include, link to, or wrap any third-party scanning software; all functionality
is implemented with the Python standard library.

## Usage
python gat.py --ip 127.0.0.1
# or interactive menu
python gat.py

## Runtime Files (Ignored by Git)
- data/gat_security.db
- logs/scan.log, logs/error.log
- results/reports/*.json
- results/network_map.html

## License
MIT
