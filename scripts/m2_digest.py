"""Digest Milestone 2 run records into one table and one per scenario summary.

Reads the evidence folder written by scripts/m2-experiments.sh and prints
Markdown: a results table, then for each scenario the probes the agent ran, the
submitted diagnosis, the evidence check, the packet capture, and the
verification output. The report tables come from the digest, so every number in
the report traces back to a run record.

Usage: python3 scripts/m2_digest.py <evidence folder> [--json out.json]
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path


def load(folder: Path) -> list[dict]:
    rows = []
    manifest = folder / "manifest.tsv"
    entries = list(csv.DictReader(manifest.open(), delimiter="\t")) if manifest.exists() else []
    for entry in entries:
        sdir = folder / entry["dir"]
        records = sorted(sdir.glob("*.json"))
        rec = json.loads(records[-1].read_text()) if records else None
        rows.append({**entry, "path": sdir, "record": rec, "runs": len(records)})
    return rows


def probe_line(p: dict) -> str:
    parsed = p.get("parsed") or {}
    t = parsed.get("timings") or {}
    extra = ""
    if p["tool"] == "curl":
        extra = f" connect {t.get('tcp_connect_ms')} ms, total {t.get('total_ms')} ms"
    return (
        f"| {p['id']} | {p['tool']} | `{json.dumps(p['args'])}` | {parsed.get('outcome')} | "
        f"{p.get('summary')}{extra} | {p.get('duration_ms')} |"
    )


def main() -> None:
    folder = Path(sys.argv[1])
    rows = load(folder)
    out = []
    out.append("| Scenario | Truth | Label | Conf | Probes | Turns | Wall s | Outcome | Match | Malformed |")
    out.append("|---|---|---|---|---|---|---|---|---|---|")
    for r in rows:
        rec = r["record"] or {}
        d = rec.get("diagnosis") or {}
        out.append(
            f"| {r['dir']} | {r['truth']} | {d.get('label')} | {d.get('confidence')} | "
            f"{rec.get('probes_used')} | {len(rec.get('turns', []))} | {rec.get('wall_s')} | "
            f"{rec.get('outcome', r['status'])} | {rec.get('matches_truth')} | "
            f"{len(rec.get('malformed_tool_calls', []) or [])} |"
        )
    for r in rows:
        rec = r["record"]
        out.append(f"\n## {r['dir']}\n\n{r['description']}  \nTruth: {r['truth']}  Status: {r['status']}")
        if not rec:
            continue
        out.append(f"Run ID: {rec['run_id']}  Skill sha256: {rec['skill']['sha256'][:12]}")
        out.append("\n| ID | Tool | Args | Outcome | Summary | ms |\n|---|---|---|---|---|---|")
        out.extend(probe_line(p) for p in rec.get("probes", []))
        for p in rec.get("probes", []):
            raw = (p.get("stdout") or "") + "\n" + (p.get("stderr") or "")
            if p["tool"] == "curl":
                raw = p.get("stderr") or ""
            out.append(f"\n{p['id']} raw ({p['command']}):\n```\n{raw.strip()[:900]}\n```")
        out.append(f"\nDiagnosis: `{json.dumps(rec.get('diagnosis'))}`")
        out.append(f"Evidence check: `{json.dumps(rec.get('evidence_check'))}`")
        for key in ("rejected_probes", "malformed_tool_calls", "invalid_submissions", "reprompts", "errors"):
            if rec.get(key):
                out.append(f"{key}: `{json.dumps(rec[key])[:600]}`")
        cap = r["path"] / "capture.txt"
        if cap.exists():
            lines = cap.read_text().splitlines()
            out.append(f"\nCapture ({len(lines)} lines):\n```\n" + "\n".join(lines[:60]) + "\n```")
        ver = r["path"] / "verify.txt"
        if ver.exists():
            out.append("\nVerify:\n```\n" + ver.read_text()[:2500] + "\n```")
    print("\n".join(out))
    if "--json" in sys.argv:
        dest = Path(sys.argv[sys.argv.index("--json") + 1])
        dest.write_text(json.dumps([{**r, "path": str(r["path"])} for r in rows], indent=1, default=str))


if __name__ == "__main__":
    main()
