"""Render an agent run record as a terminal style PNG for the report figures.

The image shows the run header, each probe with the parsed result, the final
diagnosis, the ground truth, and the run statistics. Thinking excerpts and the
progress spinner stay out; the full console export sits beside the run record.

Usage: python3 render_figure.py <run record.json> <out.png>
"""

import json
import sys
import textwrap

from PIL import Image, ImageDraw, ImageFont

FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
SIZE, LINE, PAD, WIDTH = 30, 40, 36, 84
# Grayscale for APA 7 figures: black text on white, gray for secondary lines, and bold
# instead of color for failed probes, so the figure prints and reads without color.
BG, FG, DIM, KEY = (255, 255, 255), (25, 25, 25), (105, 105, 105), (0, 0, 0)
OK, BAD, WARN, WHITE = (25, 25, 25), (0, 0, 1), (60, 60, 60), (0, 0, 0)
BORDER = (150, 150, 150)
FAIL_WORDS = (
    "refused",
    "failed",
    "100% loss",
    "no DNS response",
    "could not",
    "timed out",
    "no TCP connection",
    "unreachable",
    "not send",
    "verdict tcp_",
    "verdict dns_",
    "verdict arp_",
    "verdict nothing",
    "missing",
    "no socket",
    "loopback address only",
)


def args_text(p):
    a = p["args"]
    if p["tool"] == "dig":
        return f"{a['name']} {a.get('record_type', 'A')}" + (
            f" @{a['server']}" if a.get("server") else ""
        )
    if p["tool"] == "ping":
        return f"{a['host']} count {a.get('count', 3)}"
    if p["tool"] == "host_state":
        return f"{a['host']} {a['view']}"
    return a["url"]


def lines_for(rec):
    out = []  # (text, color, bold)
    sk = rec["skill"]
    out.append((f"run      {rec['run_id']}", FG, False))
    out.append(
        (
            f"model    qwen3:8b  seed 7  think on   skill {sk['name']} v{sk['version']} {sk['sha256'][:12]}",
            DIM,
            False,
        )
    )
    out.append(("", FG, False))
    queue = list(rec["probes"])
    for t in rec["turns"]:
        out.append(
            (
                f"turn {t['index']}  {t.get('eval_count', 0)} output tokens  {t.get('wall_ms', 0) / 1000:.1f} s",
                DIM,
                False,
            )
        )
        for call in t.get("tool_calls") or []:
            if call.get("name") in ("dig", "ping", "curl", "wire", "host_state") and queue:
                p = queue.pop(0)
                out.append((f"  {p['id']} {p['tool']} {args_text(p)}", WHITE, True))
                s = p.get("summary") or ""
                color = BAD if any(w in s for w in FAIL_WORDS) else OK
                for w in textwrap.wrap(s, WIDTH - 6):
                    out.append(("      " + w, color, False))
        content = (t.get("content") or "").strip()
        if content.startswith("submit_diagnosis"):
            out.append(
                (
                    "  submit_diagnosis printed as text, not called through the tool interface",
                    WARN,
                    False,
                )
            )
    out.append(("", FG, False))
    d = rec.get("diagnosis")
    printed = False
    if not d:
        for t in reversed(rec["turns"]):
            c = (t.get("content") or "").strip()
            if c.startswith("submit_diagnosis"):
                d = json.loads(c[len("submit_diagnosis") :].strip())
                printed = True
                break
    title = "diagnosis (printed call, recovered from the final turn)" if printed else "diagnosis"
    out.append((title, KEY, True))
    if d:
        out.append((f"  label        {d['label']}", WHITE, True))
        out.append((f"  confidence   {d['confidence']}", FG, False))
        out.append((f"  evidence     {', '.join(d['evidence'])}", FG, False))
        wrapped = textwrap.wrap(d["rationale"], WIDTH - 15)
        for i, w in enumerate(wrapped):
            out.append(((f"  rationale    " if i == 0 else " " * 15) + w, FG, False))
    truth = rec.get("truth")
    match = d and d.get("label") == truth
    out.append(
        (
            f"  ground truth {truth}, hidden from the model; "
            + ("the answer matches" if match else "the answer differs"),
            OK if match else WARN,
            False,
        )
    )
    out.append(("", FG, False))
    out.append(
        (
            f"probes {rec['probes_used']}/12  turns {len(rec['turns'])}  wall {rec['wall_s']:.1f} s  "
            f"outcome {rec['outcome']}  malformed calls {len(rec.get('malformed_tool_calls') or [])}",
            DIM,
            False,
        )
    )
    return out


def render(rec_path, png_path):
    rec = json.loads(open(rec_path).read())
    lines = lines_for(rec)
    font, bold = ImageFont.truetype(FONT, SIZE), ImageFont.truetype(BOLD, SIZE)
    cw = font.getlength("M")
    w = int(PAD * 2 + cw * WIDTH)
    h = PAD * 2 + LINE * len(lines)
    im = Image.new("RGB", (w, h), BG)
    dr = ImageDraw.Draw(im)
    for i, (text, color, isbold) in enumerate(lines):
        # A failed probe summary prints in bold; color carries no meaning in grayscale.
        heavy = isbold or color == BAD
        dr.text((PAD, PAD + i * LINE), text, fill=(0, 0, 0) if color == BAD else color, font=bold if heavy else font)
    dr.rectangle([0, 0, w - 1, h - 1], outline=BORDER, width=3)
    im.save(png_path, optimize=True)
    return im.size


if __name__ == "__main__":
    print(render(sys.argv[1], sys.argv[2]))
