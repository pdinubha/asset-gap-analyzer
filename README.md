# asset-gap-analyzer

Compares what is **actually on the network** (Nmap discovery) against what the **CMDB says should be there**, and reports every gap: rogue devices, unapproved open ports, risky services, stale or duplicate records, and configuration drift.

Accurate asset inventory is the foundation of vulnerability management. You can't patch, scan, or protect a system you don't know exists, and a CMDB full of stale records sends remediation work to machines that are already gone.

## What it detects

| Gap | Severity | Example from the sample data |
|---|---|---|
| Undocumented asset | High | A Raspberry Pi (`10.0.9.99`) on the network with no CMDB record |
| Risky service | High | Telnet (23) and VNC (5900) open on that rogue device |
| Unapproved open port | High/Medium | FTP (21) on a file server; RDP (3389) on a domain controller; Tomcat (8080) on a web server |
| OS mismatch | Medium | CMDB says Windows Server 2019, Nmap fingerprints Linux; the IP was likely reassigned |
| MAC mismatch | Medium | Print server MAC differs from the CMDB: hardware swap, IP reuse, or spoofing |
| Duplicate CMDB record | Medium | Two records for `file-srv-01` with different IPs |
| Hostname mismatch | Low | CMDB `wiki-01`, DNS `kb-01` |
| Baseline drift | Low | Approved port 631 (IPP) no longer open on the print server |
| Stale CMDB record | Low | `backup-01` marked active but never seen on the network |

High-risk ports (Telnet, FTP, TFTP, SMB, RDP, VNC, databases, unauthenticated Redis/Elasticsearch/MongoDB) are flagged at higher severity.

## Usage

```bash
pip install -r requirements.txt

# 1. Discover (only scan networks you are authorized to scan)
nmap -sV -O -oX scan.xml 10.0.0.0/16

# 2. Export your CMDB to CSV:
#    asset_id, hostname, ip, mac, os, owner, status, approved_ports

# 3. Analyze
python -m gapanalyzer.cli --scan scan.xml --cmdb cmdb.csv
```

Try it on the included sample data:

```bash
python -m gapanalyzer.cli --scan data/sample_scan.xml --cmdb data/cmdb.csv
```

Output: `output/gap_report.md` (grouped by gap type, with recommendations) and `output/gap_report.csv` (for ticketing or a dashboard).

## How it works

- `nmap_parser.py` parses Nmap XML with the Python standard library, skipping hosts that are down and keeping only open ports with service and version info.
- `analyze.py` builds lookups by IP, then checks each discovered host against its CMDB record (ports vs. approved baseline, OS family, MAC, hostname), checks the CMDB for duplicates and for active records never seen on the network, and sorts results by severity.

## Tests

```bash
python -m pytest -q
```

## Notes

The sample scan and CMDB are synthetic lab data written in real Nmap XML format. Only scan networks you own or have written permission to scan.
