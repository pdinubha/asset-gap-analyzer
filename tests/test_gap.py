from pathlib import Path

from gapanalyzer.analyze import analyze, load_cmdb
from gapanalyzer.nmap_parser import parse_nmap_xml

DATA = Path(__file__).resolve().parent.parent / "data"


def run():
    return analyze(parse_nmap_xml(DATA / "sample_scan.xml"), load_cmdb(DATA / "cmdb.csv"))


def cats(gaps, category):
    return [g for g in gaps if g.category == category]


def test_parser_skips_down_hosts_and_reads_services():
    hosts = parse_nmap_xml(DATA / "sample_scan.xml")
    assert len(hosts) == 8
    web = next(h for h in hosts if h.ip == "10.0.1.10")
    assert web.hostname == "web-prod-01" and web.open_ports == {22, 443, 8080}


def test_undocumented_rogue_device_and_risky_services():
    gaps = run()
    assert [g.ip for g in cats(gaps, "Undocumented asset")] == ["10.0.9.99"]
    risky = {g.detail.split("/")[0] for g in cats(gaps, "Risky service")}
    assert risky == {"23", "5900"}


def test_unapproved_ports():
    unapproved = {(g.ip, g.detail.split("/")[0], g.severity) for g in cats(run(), "Unapproved open port")}
    assert ("10.0.1.10", "8080", "Medium") in unapproved
    assert ("10.0.2.21", "21", "High") in unapproved
    assert ("10.0.2.20", "3389", "High") in unapproved


def test_stale_duplicate_and_mismatches():
    gaps = run()
    assert {g.ip for g in cats(gaps, "Stale CMDB record")} == {"10.0.7.70", "10.0.2.22"}
    assert any(g.hostname == "file-srv-01" for g in cats(gaps, "Duplicate CMDB record"))
    assert [g.ip for g in cats(gaps, "MAC mismatch")] == ["10.0.6.60"]
    assert [g.ip for g in cats(gaps, "OS mismatch")] == ["10.0.4.40"]
    assert [g.ip for g in cats(gaps, "Hostname mismatch")] == ["10.0.5.50"]
    assert {g.detail.split(" ")[2] for g in cats(gaps, "Baseline drift")} == {"631"}


def test_sorted_by_severity():
    sev = [g.severity for g in run()]
    order = {"High": 0, "Medium": 1, "Low": 2}
    assert sev == sorted(sev, key=order.get)
