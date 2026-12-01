"""Parse Nmap XML output (nmap -sV -O -oX scan.xml ...) into host records using only the standard library."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field


@dataclass
class Service:
    port: int
    protocol: str
    name: str
    product: str = ""
    version: str = ""

    def label(self) -> str:
        detail = " ".join(x for x in (self.product, self.version) if x)
        return f"{self.port}/{self.protocol} {self.name}" + (f" ({detail})" if detail else "")


@dataclass
class DiscoveredHost:
    ip: str
    mac: str = ""
    hostname: str = ""
    os: str = ""
    services: list[Service] = field(default_factory=list)

    @property
    def open_ports(self) -> set[int]:
        return {s.port for s in self.services}


def parse_nmap_xml(path: str) -> list[DiscoveredHost]:
    root = ET.parse(path).getroot()
    hosts = []
    for h in root.findall("host"):
        status = h.find("status")
        if status is not None and status.get("state") != "up":
            continue
        host = DiscoveredHost(ip="")
        for addr in h.findall("address"):
            if addr.get("addrtype") == "ipv4":
                host.ip = addr.get("addr", "")
            elif addr.get("addrtype") == "mac":
                host.mac = addr.get("addr", "").upper()
        hn = h.find("hostnames/hostname")
        if hn is not None:
            host.hostname = hn.get("name", "").split(".")[0].lower()
        osmatch = h.find("os/osmatch")
        if osmatch is not None:
            host.os = osmatch.get("name", "")
        for p in h.findall("ports/port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = p.find("service")
            host.services.append(Service(
                port=int(p.get("portid")), protocol=p.get("protocol", "tcp"),
                name=svc.get("name", "unknown") if svc is not None else "unknown",
                product=svc.get("product", "") if svc is not None else "",
                version=svc.get("version", "") if svc is not None else "",
            ))
        if host.ip:
            hosts.append(host)
    return hosts
