"""Score Milestone 2 run records.

For each run: structured submission (if any), else the diagnosis the model
printed as text in the final turn. Scores the label against ground truth and
reports the submission channel separately, so a printed answer never counts as
a working tool call.
"""

import csv
import json
import re
import sys
from pathlib import Path

ROOT = Path(sys.argv[1])
OUT = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("scored.json")


def printed_diagnosis(rec):
    for turn in reversed(rec.get("turns", [])):
        text = turn.get("content") or ""
        m = re.search(r"submit_diagnosis\s*(\{.*\})", text, re.S)
        if m:
            try:
                return json.loads(m.group(1)), turn["index"]
            except json.JSONDecodeError:
                continue
    return None, None


rows = []
for sdir in sorted(p for p in ROOT.iterdir() if p.is_dir() and re.match(r"s\d\d-", p.name)):
    for path in sorted(sdir.glob("*.json")):
        rec = json.loads(path.read_text())
        diag = rec.get("diagnosis")
        channel = "tool_call" if diag else None
        turn = None
        if not diag:
            diag, turn = printed_diagnosis(rec)
            channel = "printed_text" if diag else "none"
        label = (diag or {}).get("label")
        rows.append({
            "scenario": sdir.name,
            "id": sdir.name[:3],
            "run_id": rec["run_id"],
            "truth": rec.get("truth"),
            "outcome": rec.get("outcome"),
            "channel": channel,
            "printed_turn": turn,
            "label": label,
            "confidence": (diag or {}).get("confidence"),
            "evidence": (diag or {}).get("evidence"),
            "rationale": (diag or {}).get("rationale"),
            "label_matches_truth": label == rec.get("truth") if label else False,
            "probes": [
                {"id": p["id"], "tool": p["tool"], "args": p["args"], "outcome": (p.get("parsed") or {}).get("outcome"),
                 "summary": p.get("summary"), "duration_ms": p.get("duration_ms"), "command": p.get("command")}
                for p in rec.get("probes", [])
            ],
            "rejected_probes": rec.get("rejected_probes"),
            "turns": len(rec.get("turns", [])),
            "malformed": len(rec.get("malformed_tool_calls") or []),
            "reprompts": [r["kind"] for r in rec.get("reprompts") or []],
            "wall_s": rec.get("wall_s"),
            "tokens": rec.get("tokens"),
            "turn_seconds": [round(t.get("wall_ms", 0) / 1000, 1) for t in rec.get("turns", [])],
            "skill_sha": rec["skill"]["sha256"],
        })

OUT.write_text(json.dumps(rows, indent=1))
fmt = "{:<34}{:<20}{:<20}{:>6} {:<13}{:>3}{:>4}{:>7}  {}"
print(fmt.format("scenario", "truth", "label", "conf", "channel", "P", "T", "wall", "outcome"))
for r in rows:
    print(fmt.format(r["scenario"], str(r["truth"]), str(r["label"]), str(r["confidence"]), r["channel"],
                     len(r["probes"]), r["turns"], round(r["wall_s"] or 0), r["outcome"]))
