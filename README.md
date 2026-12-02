# asset-gap-analyzer

Compares an Nmap scan of a network against a CMDB export and lists the differences. If the inventory is wrong, vulnerability scanning and patching miss things, so this is meant as a quick sanity check.

It flags:

- hosts on the network that aren't in the CMDB
- risky services on those hosts (Telnet, FTP, VNC, RDP, exposed databases, etc.)
- open ports that aren't in a host's approved list
- approved ports that are no longer open
- OS, MAC address, or hostname that doesn't match the CMDB record
- duplicate CMDB records
- CMDB records marked active that weren't seen on the network

## Usage

```
pip install -r requirements.txt
python -m gapanalyzer.cli --scan data/sample_scan.xml --cmdb data/cmdb.csv
```

For a real network, run something like `nmap -sV -O -oX scan.xml <range>` (only on networks you're authorized to scan). Export the CMDB to CSV with these columns: `asset_id, hostname, ip, mac, os, owner, status, approved_ports`.

Results go to `output/gap_report.md` and `output/gap_report.csv`.

## Sample data

The sample scan and CMDB are made up, but the scan uses the real Nmap XML format. They include a few planted problems: an unknown Raspberry Pi running Telnet and VNC, FTP open on a file server, RDP open on a domain controller, a MAC address mismatch on a print server, a duplicate CMDB record, and two records for machines that no longer exist.

## Tests

```
python -m pytest -q
```

## Limitations

- Hosts are matched on IP address. On networks with DHCP, matching on MAC address or hostname would work better.
- OS comparison is only at the family level (Windows, Linux, and so on), because Nmap's OS fingerprinting isn't precise enough for more.
