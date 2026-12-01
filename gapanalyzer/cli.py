"""python -m gapanalyzer.cli --scan data/sample_scan.xml --cmdb data/cmdb.csv"""
from __future__ import annotations

import argparse
from pathlib import Path

from .analyze import analyze, load_cmdb, to_frame
from .nmap_parser import parse_nmap_xml


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description="Compare Nmap discovery results against a CMDB baseline.")
    ap.add_argument("--scan", required=True, help="Nmap XML output (-oX)")
    ap.add_argument("--cmdb", required=True, help="CMDB export CSV")
    ap.add_argument("--out", default="output")
    args = ap.parse_args(argv)

    discovered = parse_nmap_xml(args.scan)
    cmdb = load_cmdb(args.cmdb)
    df = to_frame(analyze(discovered, cmdb))

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    df.to_csv(out / "gap_report.csv", index=False)

    lines = ["# Asset Gap Analysis", "",
             f"- Hosts discovered: **{len(discovered)}**",
             f"- CMDB records: **{len(cmdb)}**",
             f"- Gaps found: **{len(df)}** "
             f"({(df['severity'] == 'High').sum()} high, {(df['severity'] == 'Medium').sum()} medium, {(df['severity'] == 'Low').sum()} low)", ""]
    for cat, grp in df.groupby("category", sort=False):
        lines += [f"## {cat} ({len(grp)})", "", "| Severity | IP | Hostname | Detail | Recommendation |", "|---|---|---|---|---|"]
        lines += [f"| {r.severity} | {r.ip} | {r.hostname} | {r.detail} | {r.recommendation} |" for r in grp.itertuples()]
        lines.append("")
    (out / "gap_report.md").write_text("\n".join(lines))
    print("\n".join(lines[:6]))


if __name__ == "__main__":
    main()
