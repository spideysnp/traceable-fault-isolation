"""Rich console output for probes and agent runs.

A console created with ``record=True`` keeps every printed line, so each command
can export the session as plain text and SVG for milestone evidence.
"""

from __future__ import annotations

import json
from typing import Any

from rich.console import Console, Group
from rich.json import JSON
from rich.padding import Padding
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .probes import ProbeResult
from .records import display_path

GOOD, WARN, BAD = "green", "yellow", "red"


def make_console(record: bool = False, stderr: bool = False) -> Console:
    """Create a console capped at 120 columns, so exports stay readable on a page."""
    console = Console(record=record, stderr=stderr)
    if console.width > 120:
        console = Console(record=record, stderr=stderr, width=120)
    return console


def outcome_style(tool: str, parsed: dict[str, Any]) -> str:
    """Color a probe result: green for a healthy result, yellow for partial, red for failure."""
    outcome = parsed.get("outcome")
    if tool == "dig":
        if outcome == "answer" and parsed.get("status") == "NOERROR" and parsed.get("answers"):
            return GOOD
        return WARN if outcome == "answer" else BAD
    if tool == "ping":
        if outcome == "reply":
            return GOOD if not parsed.get("loss_pct") else WARN
        return BAD
    if tool == "curl":
        if outcome == "connected":
            code = parsed.get("http_code") or 0
            return GOOD if 200 <= code < 400 else WARN
        return BAD
    if tool == "wire":
        return GOOD if parsed.get("verdict") == "http_response" else BAD
    if tool == "host_state":
        if outcome != "listed":
            return BAD
        if "port_state" in parsed:
            return GOOD if parsed["port_state"] == "all_addresses" else BAD
        cover = parsed.get("route_to") or {}
        return GOOD if all(item.get("route") for item in cover.values()) else BAD
    return WARN


def _args_text(tool: str, args: dict[str, Any]) -> str:
    """Render probe arguments in the form an operator would type."""
    if tool == "dig":
        server = f" @{args['server']}" if args.get("server") else ""
        return f"{args.get('name')} {args.get('record_type', 'A')}{server}"
    if tool == "ping":
        return f"{args.get('host')} count {args.get('count', 3)}"
    if tool in ("curl", "wire"):
        return str(args.get("url"))
    if tool == "host_state":
        return f"{args.get('host')} {args.get('view')}"
    return json.dumps(args)


def probe_panel(result: ProbeResult) -> Panel:
    """Render one probe: summary, exact command, parsed fields, and raw output."""
    style = outcome_style(result.tool, result.parsed)
    header = Text.assemble(
        (f"{result.id} ", "bold"),
        (f"{result.tool} ", "bold cyan"),
        _args_text(result.tool, result.args),
    )
    raw = (result.stdout + ("\n" + result.stderr if result.stderr.strip() else "")).strip()
    parts = [
        header,
        Text(result.summary, style=f"bold {style}"),
        Text(f"$ {result.command}", style="dim"),
        Text("parsed", style="bold"),
        JSON(json.dumps(result.parsed)),
    ]
    if result.tool == "wire":
        lines = (result.attachments or {}).get("key_lines") or []
        if lines:
            parts += [Text("key packets", style="bold"), Text("\n".join(lines), style="dim")]
    elif result.tool != "curl" and raw:
        parts += [Text("raw output", style="bold"), Text(raw, style="dim")]
    return Panel(Group(*parts), title="tfi probe", border_style=style, expand=True)


def _first_lines(text: str, limit_chars: int = 320) -> tuple[str, int]:
    """Return an excerpt cut at a word boundary and the count of characters left out."""
    clean = " ".join(text.split())
    if len(clean) <= limit_chars:
        return clean, 0
    cut = clean[:limit_chars].rsplit(" ", 1)[0]
    return cut, len(clean) - len(cut)


class ConsoleReporter:
    """Renders agent run events: header, turns, probes, notes, and the diagnosis panel."""

    def __init__(self, console: Console, verbose: bool = False) -> None:
        self.console = console
        self.verbose = verbose
        self._status = None
        self._model = "model"

    # run lifecycle -----------------------------------------------------------
    def run_start(self, info: dict[str, Any]) -> None:
        self._model = info["model"]
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="bold cyan", no_wrap=True)
        grid.add_column(overflow="fold")
        options = info["options"]
        grid.add_row("run", info["run_id"])
        grid.add_row("target", info["target"])
        digest = (info.get("digest") or "unknown").replace("sha256:", "")[:12]
        grid.add_row(
            "model",
            f"{info['model']}  digest {digest}  Ollama {info.get('ollama_version') or 'unknown'}",
        )
        grid.add_row(
            "options",
            "  ".join(f"{k} {v}" for k, v in options.items())
            + f"  think {'on' if info['think'] else 'off'}",
        )
        skill = info.get("skill")
        if skill is not None:
            grid.add_row(
                "skill",
                Text.assemble(
                    (f"{skill.name} v{skill.version} loaded into the system prompt", GOOD)
                ),
            )
            grid.add_row(
                "",
                f"sha256 {skill.short_hash}  about {skill.approx_tokens} tokens  "
                f"{display_path(skill.path)}",
            )
        else:
            grid.add_row("skill", Text("none (Arm A)", style=WARN))
        grid.add_row(
            "probes",
            f"cap {info['probe_cap']}  vantage {info['vantage']}  "
            "tools dig, ping, curl, submit_diagnosis",
        )
        self.console.print(Panel(grid, title="tfi agent", border_style="cyan"))

    def turn_start(self, index: int, tools: list[str]) -> None:
        self._status = self.console.status(f"turn {index}: waiting for {self._model}")
        self._status.start()

    def turn_end(self, turn: dict[str, Any]) -> None:
        if self._status is not None:
            self._status.stop()
            self._status = None
        if turn.get("error"):
            self.console.print(Text(f"turn {turn['index']}: model error: {turn['error']}", BAD))
            return
        seconds = (turn.get("wall_ms") or 0) / 1000.0
        tokens = turn.get("eval_count") or 0
        self.console.print(
            Text.assemble(
                (f"turn {turn['index']}", "bold"), f"  {tokens} output tokens  {seconds:.1f} s"
            )
        )
        thinking = turn.get("thinking") or ""
        if thinking.strip():
            if self.verbose:
                text = thinking.strip()
            else:
                excerpt, rest = _first_lines(thinking)
                text = excerpt + (f"  [{rest} more characters in the run record]" if rest else "")
            self.console.print(Padding(Text(f"thinking: {text}", style="dim italic"), (0, 0, 0, 2)))
        content = (turn.get("content") or "").strip()
        if content:
            self.console.print(Padding(Text(f"reply: {content}", style="italic"), (0, 0, 0, 2)))

    def probe(self, result: ProbeResult, used: int, cap: int) -> None:
        style = outcome_style(result.tool, result.parsed)
        self.console.print(
            Text.assemble(
                "  ",
                (f"{result.id}", "bold"),
                " ",
                (result.tool, "bold cyan"),
                " ",
                _args_text(result.tool, result.args),
                (f"   [{used}/{cap}]", "dim"),
            )
        )
        self.console.print(Padding(Text(result.summary, style=style), (0, 0, 0, 6)))
        if self.verbose:
            self.console.print(Text(f"      $ {result.command}", style="dim"))

    def probe_rejected(self, tool: str, args: dict[str, Any], reason: str) -> None:
        self.console.print(Text(f"  rejected {tool} {json.dumps(args)}: {reason}", style=WARN))

    def note(self, kind: str, text: str) -> None:
        self.console.print(Text(f"  {kind}: {text}", style=WARN))

    def run_end(self, record: dict[str, Any]) -> None:
        if self._status is not None:
            self._status.stop()
        diagnosis = record.get("diagnosis")
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="bold cyan", no_wrap=True)
        grid.add_column(overflow="fold")
        if diagnosis:
            check = record.get("evidence_check") or {}
            grid.add_row("label", Text(diagnosis["label"], style="bold"))
            grid.add_row("confidence", f"{diagnosis['confidence']:.2f}")
            grid.add_row("evidence", ", ".join(diagnosis["evidence"]))
            grid.add_row("rationale", diagnosis["rationale"])
            if check.get("ok"):
                grid.add_row(
                    "evidence check",
                    Text(f"{len(check['cited'])} cited, all from the current run", GOOD),
                )
            else:
                grid.add_row(
                    "evidence check",
                    Text(
                        "cited IDs missing from the current run: "
                        + ", ".join(check.get("unknown", [])),
                        BAD,
                    ),
                )
        else:
            grid.add_row("label", Text("no diagnosis submitted", style=BAD))
        grid.add_row("outcome", record.get("outcome") or "unknown")
        if record.get("truth"):
            match = record.get("matches_truth")
            abstained = bool(diagnosis) and diagnosis["label"] == "UNDETERMINED"
            verdict = "matches" if match else ("abstains" if abstained else "differs")
            grid.add_row(
                "ground truth",
                Text(
                    f"{record['truth']}, given by the operator and hidden from the model; "
                    f"the answer {verdict}",
                    GOOD if match else WARN,
                ),
            )
        style = GOOD if record.get("outcome") == "submitted" else BAD
        self.console.print(Panel(grid, title="diagnosis", border_style=style))
        tokens = record.get("tokens") or {}
        self.console.print(
            Text(
                f"probes {record.get('probes_used')}/{record['limits']['probe_cap']}  "
                f"turns {len(record.get('turns', []))}  wall {record.get('wall_s')} s  "
                f"prompt tokens {tokens.get('prompt_eval_total')}  "
                f"output tokens {tokens.get('eval_total')}  "
                f"malformed calls {len(record.get('malformed_tool_calls', []))}",
                style="dim",
            )
        )
