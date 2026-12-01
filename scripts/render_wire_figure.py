"""Render the packet signatures of failed connection attempts as one timeline figure.

Usage:
    uv run --with matplotlib python scripts/render_wire_figure.py OUT.png LABEL=SOURCE ...

SOURCE is a capture (``capture.pcap``) or a run record (``*.json``). A run record
supplies the pcap of its last wire probe; a capture supplies the last connection
attempt toward the target address. Each lane shows the packets of one attempt on a
logarithmic time axis that starts at the first packet of the attempt.
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from tfi import wire

CLIENT = "10.77.2.10"
PORT = 80
# Grayscale with a distinct shape and fill per packet kind, so the figure reads in
# print and for readers with color vision deficiencies (APA 7 figure guidance).
KINDS = {
    "ARP Request": dict(marker="o", facecolor="white", edgecolor="black"),
    "TCP SYN": dict(marker="s", facecolor="black", edgecolor="black"),
    "TCP RST": dict(marker="D", facecolor="#8c8c8c", edgecolor="black"),
    "ICMP Unreachable": dict(marker="^", facecolor="white", edgecolor="black"),
}
INK, MUTED = "#000000", "#4d4d4d"


def load(source: Path) -> list[dict]:
    if source.suffix == ".json":
        record = json.loads(source.read_text())
        wires = [p for p in record.get("probes", []) if p["tool"] == "wire"]
        if wires and (wires[-1].get("attachments") or {}).get("pcap_b64"):
            return wire.packets_from_pcap(base64.b64decode(wires[-1]["attachments"]["pcap_b64"]))
        source = source.parent / "capture.pcap"
    return wire.packets_from_pcap(source.read_bytes())


def events(packets: list[dict]) -> list[tuple[float, str]]:
    """Return (time, kind) for the last connection attempt toward port 80.

    The attempt starts at the first SYN of the last SYN burst. Without any SYN, the
    attempt is the last ARP burst for an address other than the resolver and web,
    e.g. the stale address of s03. The window spans 4.6 s: the last SYN retransmission
    before the 5 s curl limit.
    """
    syns = [
        p for p in packets
        if p["kind"] == "ipv4" and p["proto"] == "tcp" and p["src"] == CLIENT
        and p.get("syn") and not p.get("ack_flag") and p.get("dport") == PORT
    ]  # fmt: skip
    if syns:
        anchor = syns[-1]
        for p in reversed(syns[:-1]):
            if anchor["t_ms"] - p["t_ms"] > 4000:
                break
            anchor = p
        target, t0 = anchor["dst"], anchor["t_ms"]
    else:
        arps = [
            p for p in packets
            if p["kind"] == "arp" and p["op"] == "request" and p["sender_ip"] == CLIENT
            and p["target_ip"] not in ("10.77.2.53", "10.77.2.80")
        ]  # fmt: skip
        if not arps:
            return []
        anchor = arps[-1]
        for p in reversed(arps[:-1]):
            if anchor["t_ms"] - p["t_ms"] > 4000:
                break
            anchor = p
        target, t0 = anchor["target_ip"], anchor["t_ms"]
    out = []
    for p in packets:
        t = p["t_ms"] - t0
        if t < -100 or t > 4600:
            continue
        if p["kind"] == "arp":
            if p["op"] == "request" and p["sender_ip"] == CLIENT and p["target_ip"] == target:
                out.append((t, "ARP Request"))
        elif p["proto"] == "tcp" and PORT in (p.get("sport"), p.get("dport")):
            if p["src"] == CLIENT and p.get("syn") and not p.get("ack_flag"):
                out.append((t, "TCP SYN"))
            elif p["dst"] == CLIENT and p.get("rst"):
                out.append((t, "TCP RST"))
        elif (
            p.get("icmp_type") == 3
            and p["dst"] == CLIENT
            and (p.get("quoted") or {}).get("proto") == "tcp"
        ):
            out.append((t, "ICMP Unreachable"))
    first = min(t for t, _ in out)
    return [(t - first + 0.1, kind) for t, kind in out]


def main() -> None:
    out = Path(sys.argv[1])
    lanes = [arg.split("=", 1) for arg in sys.argv[2:]]
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10})
    fig, ax = plt.subplots(figsize=(6.5, 0.55 * len(lanes) + 1.6), dpi=220)
    for row, (_label, source) in enumerate(lanes):
        y = len(lanes) - row
        evs = events(load(Path(source)))
        for t, kind in evs:
            ax.scatter(t, y, s=44, linewidths=1.0, zorder=3, **KINDS[kind])
        if not evs:
            ax.text(0.12, y, "No packet toward web left the client", va="center",
                    color=MUTED, fontsize=9, style="italic")  # fmt: skip
    ax.set_yticks(range(len(lanes), 0, -1), [label for label, _ in lanes], color=INK)
    ax.set_xscale("log")
    ax.set_xlim(0.08, 8000)
    ax.set_ylim(0.4, len(lanes) + 0.6)
    ax.set_xticks(
        [0.1, 1, 10, 100, 1000, 5000], ["0", "1 ms", "10 ms", "100 ms", "1 s", "5 s"], color=INK
    )
    ax.set_xlabel("Time After the First Packet of the Attempt (Logarithmic Scale)", color=INK)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(INK)
    ax.tick_params(axis="y", length=0)
    ax.tick_params(axis="x", which="minor", length=2, color=MUTED)
    handles = [
        plt.Line2D(
            [], [], linestyle="", markersize=7, markeredgewidth=1.1, label=k,
            marker=v["marker"], markerfacecolor=v["facecolor"], markeredgecolor=v["edgecolor"],
        )
        for k, v in KINDS.items()
    ]  # fmt: skip
    # APA 7: the legend sits beneath the image, in title case.
    fig.legend(handles=handles, loc="lower center", ncol=4, frameon=False, fontsize=9,
               bbox_to_anchor=(0.5, 0.0))  # fmt: skip
    fig.tight_layout(rect=(0, 0.07, 1, 1))
    fig.savefig(out, facecolor="white")
    print(out)


if __name__ == "__main__":
    main()
