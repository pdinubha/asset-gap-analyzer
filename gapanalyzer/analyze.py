"""Gap analysis: discovered assets vs. CMDB baseline."""
from __future__ import annotations

from dataclasses import dataclass

import pandas as pd

from .nmap_parser import DiscoveredHost

# Services that should almost never be open and are flagged regardless of baseline
RISKY_PORTS = {
    21: "FTP (cleartext credentials)", 23: "Telnet (cleartext remote access)", 69: "TFTP (no authentication)",
    445: "SMB", 3389: "RDP", 5900: "VNC", 1433: "MS SQL", 3306: "MySQL", 6379: "Redis (often unauthenticated)",
    9200: "Elasticsearch (often unauthenticated)", 27017: "MongoDB (often unauthenticated)",
}

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}


@dataclass
class Gap:
    category: str
    severity: str
    ip: str
    hostname: str
    detail: str
    recommendation: str


def load_cmdb(path: str) -> pd.DataFrame:
    cmdb = pd.read_csv(path, dtype=str).fillna("")
    cmdb["hostname"] = cmdb["hostname"].str.lower().str.strip()
    cmdb["mac"] = cmdb["mac"].str.upper().str.strip()
    cmdb["approved_ports"] = cmdb["approved_ports"].apply(
        lambda s: {int(p) for p in str(s).replace(";", ",").split(",") if p.strip()})
    return cmdb


def os_family(os_name: str) -> str:
    s = os_name.lower()
    for fam in ("windows", "linux", "freebsd", "macos", "ios"):
        if fam in s:
            return fam
    return s.split(" ")[0] if s else ""


def analyze(discovered: list[DiscoveredHost], cmdb: pd.DataFrame) -> list[Gap]:
    gaps: list[Gap] = []

    for col, label in (("ip", "IP address"), ("hostname", "hostname"), ("mac", "MAC address")):
        vals = cmdb[cmdb[col] != ""][col]
        for val in sorted(vals[vals.duplicated()].unique()):
            ids = ", ".join(cmdb[cmdb[col] == val]["asset_id"])
            gaps.append(Gap("Duplicate CMDB record", "Medium", val if col == "ip" else "", val if col == "hostname" else "",
                            f"Same {label} '{val}' on records {ids}", "Merge or retire the duplicate records."))

    by_ip = {r.ip: r for r in cmdb.itertuples()}
    found_ips = {h.ip for h in discovered}

    for h in discovered:
        rec = by_ip.get(h.ip)
        if rec is None:
            svc = ", ".join(s.label() for s in h.services) or "no open ports"
            gaps.append(Gap("Undocumented asset", "High", h.ip, h.hostname,
                            f"Discovered on the network but not in the CMDB. OS: {h.os or 'unknown'}. Services: {svc}",
                            "Identify the owner, then onboard to the CMDB or remove from the network."))
            for s in h.services:
                if s.port in RISKY_PORTS:
                    gaps.append(Gap("Risky service", "High", h.ip, h.hostname, f"{s.label()}: {RISKY_PORTS[s.port]}",
                                    "Disable the service or restrict it to approved management networks."))
            continue

        extra = h.open_ports - rec.approved_ports
        for s in h.services:
            if s.port in extra:
                risky = s.port in RISKY_PORTS
                gaps.append(Gap("Unapproved open port", "High" if risky else "Medium", h.ip, rec.hostname,
                                f"{s.label()} is open but not in the approved baseline" + (f" ({RISKY_PORTS[s.port]})" if risky else ""),
                                "Close the port, or document a justification and add it to the baseline."))
        for p in sorted(rec.approved_ports - h.open_ports):
            gaps.append(Gap("Baseline drift", "Low", h.ip, rec.hostname,
                            f"Approved port {p} is not open; the service may be down or decommissioned",
                            "Confirm the service status and update the baseline."))
        if rec.os and h.os and os_family(rec.os) != os_family(h.os):
            gaps.append(Gap("OS mismatch", "Medium", h.ip, rec.hostname,
                            f"CMDB says '{rec.os}', scan fingerprinted '{h.os}'",
                            "Verify the host; the IP may have been reassigned or the record is stale."))
        if rec.mac and h.mac and rec.mac != h.mac:
            gaps.append(Gap("MAC mismatch", "Medium", h.ip, rec.hostname,
                            f"CMDB MAC {rec.mac} but scan saw {h.mac}",
                            "Possible hardware swap, IP reassignment, or spoofing. Investigate."))
        if rec.hostname and h.hostname and rec.hostname != h.hostname:
            gaps.append(Gap("Hostname mismatch", "Low", h.ip, rec.hostname,
                            f"CMDB hostname '{rec.hostname}' but DNS returned '{h.hostname}'",
                            "Reconcile DNS and CMDB records."))

    for rec in cmdb.itertuples():
        if rec.status.lower() == "active" and rec.ip not in found_ips:
            gaps.append(Gap("Stale CMDB record", "Low", rec.ip, rec.hostname,
                            "Marked active in the CMDB but not seen on the network",
                            "Confirm whether the asset was decommissioned; retire the record if so."))

    return sorted(gaps, key=lambda g: (SEVERITY_ORDER[g.severity], g.category, g.ip))


def to_frame(gaps: list[Gap]) -> pd.DataFrame:
    return pd.DataFrame([g.__dict__ for g in gaps])
