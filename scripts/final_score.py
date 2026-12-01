"""Score the final batch (Skill v1) against ground truth and compare with Milestone 2.

Usage: uv run python scripts/final_score.py <final evidence> <m2 evidence> [out folder]

For every run the script reports the label, the confidence, the answer channel, the
probes, and an oracle label. The oracle applies the Skill v1 signature table to the
probes of the same run, so the oracle answers a narrower question than ground truth:
did the model reason correctly from the evidence the model itself collected?

Categories:
    correct             label equals ground truth
    justified_abstain   UNDETERMINED for an in set fault, and the probes of the run
                        cannot single out the fault (oracle UNDETERMINED)
    missed_commit       UNDETERMINED although the probes of the run single out the fault
    false_confidence    wrong label at confidence 0.9 or higher
    wrong               any other wrong label
Runs whose fault check failed stay out of every total.
"""

from __future__ import annotations

import csv
import json
import re
import sys
from pathlib import Path

LAB_RESOLVER = "10.77.2.53"
DOCKER_DNS = "127.0.0.11"


def last(probes: list[dict], tool: str, **args: str) -> dict | None:
    for probe in reversed(probes):
        if probe["tool"] == tool and all(probe["args"].get(k) == v for k, v in args.items()):
            return probe
    return None


def _all(probes: list[dict], tool: str) -> list[dict]:
    return [p for p in probes if p["tool"] == tool]


def _text(probe: dict) -> str:
    parsed = probe.get("parsed") or {}
    return " ".join(str(parsed.get(k) or "") for k in ("error", "connect_error")) + probe["summary"]


def oracle(probes: list[dict]) -> tuple[str, str]:
    """Apply the Skill v1 signature table to the probes of one run.

    Equivalent evidence counts: the dig server field stands in for the wire DNS
    server, a local Network is unreachable error stands in for wire nothing_sent,
    and a dig timeout from the lab resolver stands in for wire dns_no_response.
    A RST or a silent SYN without the confirming host_state view stays
    UNDETERMINED, because the row needs the view to exclude the other labels.

    Returns:
        The label the probes support and the row of the table behind the label.
    """
    for probe in _all(probes, "curl"):
        parsed = probe.get("parsed") or {}
        if parsed.get("outcome") == "connected" and 200 <= (parsed.get("http_code") or 0) < 400:
            return "NO_FAULT", "curl HTTP 2xx or 3xx"
    wire = last(probes, "wire")
    w = (wire or {}).get("parsed") or {}
    verdict = w.get("verdict")
    if verdict == "http_response":
        return "NO_FAULT", "wire http_response"

    client_routes = last(probes, "host_state", host="client", view="routes")
    no_route = verdict == "nothing_sent" or any(
        "Network is unreachable" in _text(p) or "network unreachable" in _text(p) for p in probes
    )
    if no_route:
        if client_routes is not None:
            return "L3_CLIENT_NO_ROUTE", "no packet sent; client routes confirm"
        return "L3_CLIENT_NO_ROUTE", "local Network is unreachable error"

    servers = {q.get("server") for q in w.get("dns") or []}
    servers |= {
        (p.get("parsed") or {}).get("server")
        for p in _all(probes, "dig")
        if (p.get("parsed") or {}).get("server") and not p["args"].get("server")
    }
    servers.discard(None)
    if any(server != LAB_RESOLVER for server in servers):
        return "DNS_WRONG_RESOLVER", "DNS query to a server other than the lab resolver"
    dig_silent = any(
        (p.get("parsed") or {}).get("outcome") == "no_response" for p in _all(probes, "dig")
    )
    if verdict in ("dns_no_response", "dns_rejected") or (dig_silent and wire is None):
        return "DNS_RESOLVER_DOWN", "no DNS answer from the lab resolver"
    if verdict == "arp_unanswered":
        return "DNS_STALE_RECORD", "wire arp_unanswered for the DNS answer"
    if verdict == "tcp_icmp_reject":
        return "UNDETERMINED", "wire tcp_icmp_reject: no label covers a reject"
    if verdict == "tcp_open_no_http":
        return "UNDETERMINED", "wire tcp_open_no_http: no large DF probe"

    curl_outcomes = {(p.get("parsed") or {}).get("outcome") for p in _all(probes, "curl")}
    if verdict == "tcp_reset" or (wire is None and "refused" in curl_outcomes):
        sockets = last(probes, "host_state", host="web", view="sockets")
        if sockets is None:
            return (
                "UNDETERMINED",
                "RST without web sockets: three SVC labels or a forged RST",
            )
        s = sockets["parsed"]
        state = s.get("port_state")
        listeners = s.get("other_service_listeners") or []
        others = [x for x in listeners if not x.startswith(DOCKER_DNS)]
        if state == "loopback_only":
            return "SVC_LOOPBACK_BIND", "RST, web port 80 loopback_only"
        if state == "none":
            if others:
                return "SVC_WRONG_PORT", "RST, web port 80 none, other listener"
            return "SVC_DOWN", "RST, web port 80 none"
        return "UNDETERMINED", f"RST with web port 80 {state}: a filter forged the RST"

    if verdict == "tcp_no_answer" or (wire is None and "connect_timeout" in curl_outcomes):
        pings = [p for p in _all(probes, "ping") if str(p["args"].get("host")) != LAB_RESOLVER]
        replies = bool(pings) and (pings[-1]["parsed"] or {}).get("outcome") == "reply"
        ports = {t.get("dst", "").rsplit(":", 1)[-1] for t in w.get("tcp") or []}
        if replies:
            if "443" in ports:
                return "FW_DROP_443", "silent SYN on 443, ping replies"
            return "UNDETERMINED", "silent SYN on port 80, ping replies"
        routes = last(probes, "host_state", host="web", view="routes")
        if routes is None:
            return "UNDETERMINED", "silent SYN without web routes: FW_DROP_ALL or ROUTE_ASYMMETRY"
        back = ((routes["parsed"] or {}).get("route_to") or {}).get("client", {}).get("route")
        if back:
            return "FW_DROP_ALL", "silent SYN, web holds a route back to the client"
        return "ROUTE_ASYMMETRY", "silent SYN, web lacks a route back"
    return "UNDETERMINED", f"no row matches (wire verdict {verdict})"


def printed_diagnosis(record: dict) -> dict | None:
    """Recover a diagnosis printed as text, for Milestone 2 records without D30."""
    for turn in reversed(record.get("turns", [])):
        match = re.search(r"submit_diagnosis\s*(\{.*\})", turn.get("content") or "", re.S)
        if match:
            try:
                return json.loads(match.group(1))
            except json.JSONDecodeError:
                continue
    return None


def fault_active(run_dir: Path) -> bool:
    inject = run_dir / "inject.txt"
    text = inject.read_text() if inject.exists() else ""
    if "fault check: FAILED" in text:
        return False
    return "attempt1" not in run_dir.name


def category(truth: str, label: str | None, confidence: float | None, oracle_label: str) -> str:
    if label == truth:
        return "correct"
    if label == "UNDETERMINED":
        return "justified_abstain" if oracle_label == "UNDETERMINED" else "missed_commit"
    if confidence is not None and confidence >= 0.9:
        return "false_confidence"
    return "wrong"


def score(root: Path, version: str) -> list[dict]:
    rows = []
    for run_dir in sorted(p for p in root.iterdir() if p.is_dir() and re.match(r"s\d\d-", p.name)):
        for path in sorted(run_dir.glob("*.json")):
            record = json.loads(path.read_text())
            diag = record.get("diagnosis")
            channel = record.get("diagnosis_channel") or ("tool" if diag else None)
            if not diag:
                diag = printed_diagnosis(record)
                channel = "printed_text" if diag else "none"
            diag = diag or {}
            probes = record.get("probes", [])
            v1_label, v1_row = oracle(probes)
            oracle_label, oracle_row = v1_label, v1_row
            if version == "v0.1":
                # Milestone 2 scoring: the core tool set and Skill v0.1 hold no confirming
                # probe for any lookalike row, so an abstention counted as justified.
                curl_ok = any(
                    p["tool"] == "curl" and (p["parsed"] or {}).get("outcome") == "connected"
                    for p in probes
                )
                oracle_label, oracle_row = (
                    ("NO_FAULT", "curl HTTP 2xx") if curl_ok else ("UNDETERMINED", "core tools")
                )
            truth = record.get("truth")
            label = diag.get("label")
            confidence = diag.get("confidence")
            rows.append(
                {
                    "version": version,
                    "scenario": run_dir.name,
                    "id": run_dir.name[:3],
                    "run_id": record["run_id"],
                    "truth": truth,
                    "label": label,
                    "confidence": confidence,
                    "evidence": diag.get("evidence"),
                    "rationale": diag.get("rationale"),
                    "channel": channel,
                    "outcome": record.get("outcome"),
                    "fault_active": fault_active(run_dir),
                    "tools": [p["tool"] for p in probes],
                    "probe_summaries": [f"{p['id']} {p['tool']}: {p['summary']}" for p in probes],
                    "wire_verdict": ((last(probes, "wire") or {}).get("parsed") or {}).get(
                        "verdict"
                    ),
                    "oracle_label": oracle_label,
                    "v1_table_label": v1_label,
                    "v1_table_row": v1_row,
                    "oracle_row": oracle_row,
                    "oracle_agrees": label == oracle_label,
                    "supported": label == v1_label,
                    "wire_run": any(p["tool"] == "wire" for p in probes),
                    "host_state_run": [
                        f"{p['args'].get('host')} {p['args'].get('view')}"
                        for p in probes
                        if p["tool"] == "host_state"
                    ],
                    "category": category(truth, label, confidence, oracle_label),
                    "turns": len(record.get("turns", [])),
                    "wall_s": record.get("wall_s"),
                    "skill_sha256": (record.get("skill") or {}).get("sha256"),
                }
            )
    return rows


def totals(rows: list[dict]) -> dict:
    valid = [r for r in rows if r["fault_active"]]
    n = len(valid)
    cats = [r["category"] for r in valid]
    committed = [r for r in valid if r["label"] not in (None, "UNDETERMINED", "NO_FAULT")]
    return {
        "runs": n,
        "correct": cats.count("correct"),
        "defensible": cats.count("correct") + cats.count("justified_abstain"),
        "false_confidence": cats.count("false_confidence"),
        "missed_commit": cats.count("missed_commit"),
        "tool_channel": sum(r["channel"] == "tool" for r in valid),
        "schema_channel": sum(r["channel"] == "schema_call" for r in valid),
        "oracle_agrees": sum(r["oracle_agrees"] for r in valid),
        "correct_and_supported": sum(r["category"] == "correct" and r["supported"] for r in valid),
        "wire_runs": sum(r["wire_run"] for r in valid),
        "committed_fault_labels": len(committed),
        "committed_correct": sum(r["label"] == r["truth"] for r in committed),
        "mean_probes": round(sum(len(r["tools"]) for r in valid) / n, 1) if n else None,
        "mean_wall_s": round(sum(r["wall_s"] or 0 for r in valid) / n) if n else None,
    }


def main() -> None:
    final_root, m2_root = Path(sys.argv[1]), Path(sys.argv[2])
    out = Path(sys.argv[3]) if len(sys.argv) > 3 else final_root / "analysis"
    out.mkdir(parents=True, exist_ok=True)
    m2 = score(m2_root, "v0.1")
    final = score(final_root, "v1.0")
    rows = m2 + final
    summary = {"v0.1": totals(m2), "v1.0": totals(final)}
    (out / "scored.json").write_text(json.dumps({"summary": summary, "rows": rows}, indent=1))
    with (out / "scored.csv").open("w", newline="") as handle:
        keys = [
            "version", "scenario", "truth", "label", "confidence", "channel", "category",
            "oracle_label", "oracle_agrees", "wire_verdict", "fault_active", "turns", "wall_s",
        ]  # fmt: skip
        writer = csv.DictWriter(handle, fieldnames=keys, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    fmt = "{:<5}{:<34}{:<19}{:<19}{:>5} {:<13}{:<18}{:<19}{:>5}"
    heads = ("ver", "scenario", "truth", "label", "conf", "channel", "category", "oracle", "wall")
    print(fmt.format(*heads))
    for r in rows:
        print(
            fmt.format(
                r["version"], r["scenario"] + ("" if r["fault_active"] else " *"), str(r["truth"]),
                str(r["label"]), str(r["confidence"]), str(r["channel"]), r["category"],
                r["oracle_label"], round(r["wall_s"] or 0),
            )
        )  # fmt: skip
    print("* fault check failed or injection did not take effect; excluded from totals")
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
