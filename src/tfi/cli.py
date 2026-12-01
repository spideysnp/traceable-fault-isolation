"""Command line interface: ``tfi probe``, ``tfi wire``, ``tfi skill``, ``tfi doctor``, and
``tfi agent``.

Exit codes:
    0: success
    1: a check failed, the Skill is invalid, or the agent ended without a diagnosis
    2: the request fell outside the lab boundary or named an unknown label
    3: Docker or the lab containers are unavailable
    4: Ollama or the model is unavailable
"""

from __future__ import annotations

import json
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as package_version
from pathlib import Path
from typing import Annotated

import typer
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__, config
from .display import ConsoleReporter, make_console, probe_panel
from .probes import LabError, ProbeError, ProbeRunner, check_url, tool_versions
from .records import display_path, make_run_id, write_json
from .skill import TOKEN_BUDGET, SkillError, build_system_prompt, load_skill

app = typer.Typer(
    name="tfi",
    help="Traceable Fault Isolation: evidence constrained network fault diagnosis in a Docker lab.",
    no_args_is_help=True,
    add_completion=False,
)
probe_app = typer.Typer(
    help="Run one allowlisted probe from a lab vantage and print the typed result.",
    no_args_is_help=True,
)
skill_app = typer.Typer(help="Validate and inspect the Agent Skill.", no_args_is_help=True)
app.add_typer(probe_app, name="probe")
app.add_typer(skill_app, name="skill")
wire_app = typer.Typer(help="Analyze packet captures with the wire decoder.", no_args_is_help=True)
app.add_typer(wire_app, name="wire")

VantageOpt = Annotated[str, typer.Option("--from", help="Vantage container. M1 supports client.")]
JsonOpt = Annotated[bool, typer.Option("--json", help="Print the full probe record as JSON.")]
SaveOpt = Annotated[
    Path | None,
    typer.Option("--save", help="Also write the console to <path>.txt and <path>.svg."),
]


def _save_console(console, stem: Path | None, title: str) -> None:
    """Export the recorded console as plain text and SVG side by side."""
    if stem is None:
        return
    stem.parent.mkdir(parents=True, exist_ok=True)
    console.save_text(f"{stem}.txt", clear=False)
    console.save_svg(f"{stem}.svg", title=title)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"tfi {__version__}")
        raise typer.Exit()


@app.callback()
def _root(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show the version and exit.",
        ),
    ] = False,
) -> None:
    """Traceable Fault Isolation."""


# ---------------------------------------------------------------------- probe


def _run_probe(tool: str, args: dict, vantage: str, as_json: bool, save: Path | None) -> None:
    err = make_console(stderr=True)
    try:
        result = ProbeRunner(vantage).run(tool, args)
    except ProbeError as exc:
        err.print(Text(f"rejected: {exc}", style="red"))
        raise typer.Exit(2) from exc
    except LabError as exc:
        err.print(Text(f"lab error: {exc}", style="red"))
        raise typer.Exit(3) from exc
    if save is not None:
        write_json(Path(f"{save}.json"), result.to_dict())
    if as_json:
        typer.echo(json.dumps(result.to_dict(), indent=2))
        return
    console = make_console(record=save is not None)
    console.print(probe_panel(result))
    _save_console(console, save, f"tfi probe {tool}")


@probe_app.command("dig")
def probe_dig(
    name: Annotated[str, typer.Argument(help="Hostname under tfi.test.")],
    record_type: Annotated[str, typer.Option("--type", "-t", help="Record type.")] = "A",
    server: Annotated[str | None, typer.Option(help="Resolver address to query directly.")] = None,
    vantage: VantageOpt = "client",
    as_json: JsonOpt = False,
    save: SaveOpt = None,
) -> None:
    """Query DNS with dig."""
    args = {"name": name, "record_type": record_type, "server": server}
    _run_probe("dig", args, vantage, as_json, save)


@probe_app.command("ping")
def probe_ping(
    host: Annotated[str, typer.Argument(help="Hostname under tfi.test or a 10.77.0.0/16 address.")],
    count: Annotated[int, typer.Option("--count", "-c", help="Echo requests, 1 to 5.")] = 3,
    vantage: VantageOpt = "client",
    as_json: JsonOpt = False,
    save: SaveOpt = None,
) -> None:
    """Send ICMP echo requests with ping."""
    _run_probe("ping", {"host": host, "count": count}, vantage, as_json, save)


@probe_app.command("curl")
def probe_curl(
    url: Annotated[str, typer.Argument(help="http:// or https:// URL on a lab host.")],
    vantage: VantageOpt = "client",
    as_json: JsonOpt = False,
    save: SaveOpt = None,
) -> None:
    """Fetch a URL with curl and report connect result and timing."""
    _run_probe("curl", {"url": url}, vantage, as_json, save)


@probe_app.command("wire")
def probe_wire(
    url: Annotated[str, typer.Argument(help="http:// URL on a lab host.")],
    vantage: VantageOpt = "client",
    as_json: JsonOpt = False,
    save: SaveOpt = None,
) -> None:
    """Capture packets while curl fetches the URL, then classify the exchange."""
    _run_probe("wire", {"url": url}, vantage, as_json, save)


@probe_app.command("state")
def probe_state(
    host: Annotated[str, typer.Argument(help="Lab host: web or client.")],
    view: Annotated[str, typer.Argument(help="sockets or routes.")],
    as_json: JsonOpt = False,
    save: SaveOpt = None,
) -> None:
    """Show the listening sockets or the routing table of a lab host (host_state tool)."""
    _run_probe("host_state", {"host": host, "view": view}, "client", as_json, save)


@wire_app.command("analyze")
def wire_analyze(
    pcap: Annotated[Path, typer.Argument(help="Classic pcap file, e.g. capture.pcap.")],
    name: Annotated[str | None, typer.Option(help="Target hostname.")] = "web.tfi.test",
    port: Annotated[int | None, typer.Option(help="Target TCP port.")] = 80,
    client: Annotated[str | None, typer.Option(help="Client address.")] = config.LAB_CLIENT,
    packets: Annotated[bool, typer.Option(help="Print the key packet lines.")] = False,
    as_json: JsonOpt = False,
) -> None:
    """Classify a saved capture: DNS outcome, ARP resolution, and the answer to each SYN."""
    from . import wire

    try:
        decoded = wire.packets_from_pcap(pcap.read_bytes())
    except (OSError, wire.WireError) as exc:
        typer.echo(f"cannot read {pcap}: {exc}", err=True)
        raise typer.Exit(1) from exc
    report = wire.analyze(
        decoded, client=client, name=name, port=port, lab_resolver=config.LAB_RESOLVER
    )
    if as_json:
        typer.echo(json.dumps(report, indent=2))
        return
    console = make_console()
    console.print(Text(wire.summary_line(report), style="bold"))
    console.print(Text(report["meaning"]))
    if packets:
        console.print(Text("\n".join(wire.key_lines(decoded, report["client"], port)), style="dim"))


# ---------------------------------------------------------------------- skill


@skill_app.command("check")
def skill_check(
    path: Annotated[
        Path | None,
        typer.Argument(help="Skill directory or SKILL.md. Default: skills/network-fault-isolation"),
    ] = None,
    show_prompt: Annotated[
        bool, typer.Option("--prompt", help="Print the system prompt an Arm B run sends.")
    ] = False,
    save: SaveOpt = None,
) -> None:
    """Validate SKILL.md against the Agent Skills specification and report the file hash."""
    console = make_console(record=save is not None)
    try:
        skill = load_skill(path)
    except SkillError as exc:
        console.print(Text(str(exc), style="red"))
        raise typer.Exit(1) from exc
    try:
        validator = f"skills-ref {package_version('skills-ref')}"
    except PackageNotFoundError:
        validator = "skills-ref"
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold cyan", no_wrap=True)
    grid.add_column(overflow="fold")
    grid.add_row("path", display_path(skill.path))
    grid.add_row("name", skill.name)
    grid.add_row("version", skill.version or "unset")
    grid.add_row("description", f"{len(skill.description)} of 1024 characters")
    grid.add_row("license", skill.license or "unset")
    grid.add_row("compatibility", f"{len(skill.compatibility or '')} of 500 characters")
    grid.add_row(
        "body",
        f"{len(skill.body)} characters, about {skill.approx_tokens} tokens (budget {TOKEN_BUDGET})",
    )
    grid.add_row("sha256", skill.sha256)
    verdict = Text("valid", style="green") if skill.valid else Text("invalid", style="red")
    grid.add_row("validator", Text.assemble(f"{validator}: ", verdict))
    for message in skill.errors:
        grid.add_row("error", Text(message, style="red"))
    for message in skill.warnings:
        grid.add_row("warning", Text(message, style="yellow"))
    console.print(
        Panel(grid, title="tfi skill check", border_style="green" if skill.valid else "red")
    )
    if show_prompt:
        console.print(Panel(build_system_prompt(skill), title="Arm B system prompt"))
    _save_console(console, save, "tfi skill check")
    if not skill.valid:
        raise typer.Exit(1)


# --------------------------------------------------------------------- doctor


@app.command()
def doctor(
    model: Annotated[str, typer.Option(help="Ollama model tag.")] = config.DEFAULT_MODEL,
    host: Annotated[
        str | None, typer.Option(help="Ollama URL. Default: OLLAMA_HOST or http://127.0.0.1:11434")
    ] = None,
    tool_call: Annotated[
        bool,
        typer.Option(
            "--tool-call/--no-tool-call",
            help="Send one model request to confirm structured tool calling.",
        ),
    ] = True,
    save: SaveOpt = None,
) -> None:
    """Check Docker, the lab, the Skill, Ollama, and structured tool calling."""
    import ollama

    from .agent import (
        MODEL_ERRORS,
        AgentSettings,
        loaded_models,
        model_capabilities,
        model_digest,
        ollama_base_url,
        ollama_version,
        tool_call_smoke,
    )
    from .lab import (
        client_nameservers,
        container_states,
        docker_server_version,
        image_present,
        network_internal,
    )

    console = make_console(record=save is not None)
    rows: list[tuple[str, bool | None, str]] = []
    try:
        server = docker_server_version()
        rows.append(
            (
                "Docker engine",
                server is not None,
                server or "daemon not reachable; start Docker Desktop",
            )
        )
        states = container_states()
        for name, state in states.items():
            rows.append((f"container {name}", state == "running", state))
        internal = network_internal()
        detail = {
            True: "internal, no route out of the lab",
            False: "external route present",
            None: "network missing",
        }[internal]
        rows.append((f"network {config.LAB_NETWORK}", internal is True, detail))
        if states.get("tfi-client") == "running":
            servers = client_nameservers()
            rows.append(
                (
                    "client resolv.conf",
                    servers == [config.LAB_RESOLVER],
                    ", ".join(servers) or "no nameserver line",
                )
            )
            for tool, text in tool_versions().items():
                rows.append((f"client {tool}", not text.startswith("unavailable"), text))
        present = image_present()
        rows.append(
            (
                "wire probe image",
                present,
                config.INJECTOR_IMAGE
                if present
                else f"missing; build with: docker build -t {config.INJECTOR_IMAGE} lab/injector",
            )
        )
    except LabError as exc:
        rows.append(("Docker", False, str(exc)))

    try:
        skill = load_skill()
        detail = (
            f"{skill.name} v{skill.version}, sha256 {skill.short_hash}, "
            f"about {skill.approx_tokens} tokens"
        )
        rows.append(("Skill", skill.valid, detail if skill.valid else "; ".join(skill.errors)))
    except SkillError as exc:
        rows.append(("Skill", False, str(exc)))

    base = ollama_base_url(host)
    version = ollama_version(base)
    rows.append(
        (
            "Ollama",
            version is not None,
            f"{version} at {base}"
            if version
            else f"not reachable at {base}; open the Ollama app or run: ollama serve",
        )
    )
    if version:
        client = ollama.Client(host=base, timeout=config.REQUEST_TIMEOUT_S)
        digest = model_digest(client, model)
        rows.append(
            (
                f"model {model}",
                digest is not None,
                (digest or "").replace("sha256:", "")[:12]
                if digest
                else f"not pulled; run: ollama pull {model}",
            )
        )
        if digest:
            # The agent loop needs both capabilities; Ollama reports capabilities per model.
            caps = model_capabilities(client, model)
            rows.append(
                (
                    "model capabilities",
                    {"tools", "thinking"} <= set(caps),
                    ", ".join(caps) or "none reported",
                )
            )
        if digest and tool_call:
            settings = AgentSettings(model=model)
            with console.status(f"asking {model} for one dig tool call"):
                try:
                    smoke = tool_call_smoke(client, settings)
                except MODEL_ERRORS as exc:
                    smoke = {
                        "ok": False,
                        "malformed": False,
                        "calls": [],
                        "seconds": 0,
                        "error": str(exc),
                    }
            calls = ", ".join(
                f"{c['name']}({json.dumps(c['arguments'])})" for c in smoke["calls"]
            ) or smoke.get("error", "no tool call")
            note = "; printed call found in text" if smoke["malformed"] else ""
            rows.append(
                ("structured tool call", smoke["ok"], f"{calls} in {smoke['seconds']} s{note}")
            )
            for entry in loaded_models(client):
                if entry["model"] in (model, f"{model}:latest"):
                    ctx = entry["context_length"]
                    wanted = config.OLLAMA_OPTIONS["num_ctx"]
                    rows.append(
                        (
                            "loaded context",
                            ctx == wanted if ctx else None,
                            f"{ctx} tokens (want {wanted}), GPU share {entry['gpu_share']}",
                        )
                    )

    table = Table(title="tfi doctor", show_lines=False)
    table.add_column("check", style="bold")
    table.add_column("status")
    table.add_column("detail", overflow="fold")
    for name, ok, detail in rows:
        mark = {True: Text("ok", "green"), False: Text("fail", "red"), None: Text("info", "yellow")}
        table.add_row(name, mark[ok], detail)
    console.print(table)
    _save_console(console, save, "tfi doctor")
    if any(ok is False for _, ok, _ in rows):
        raise typer.Exit(1)


# ---------------------------------------------------------------------- agent


@app.command()
def agent(
    target: Annotated[str, typer.Option(help="Service URL to check.")] = config.DEFAULT_TARGET,
    model: Annotated[str, typer.Option(help="Ollama model tag.")] = config.DEFAULT_MODEL,
    skill_path: Annotated[
        Path | None,
        typer.Option(
            "--skill", help="Skill directory or SKILL.md. Default: skills/network-fault-isolation"
        ),
    ] = None,
    out: Annotated[
        Path, typer.Option(help="Directory for run records and console exports.")
    ] = Path("runs"),
    probe_cap: Annotated[
        int, typer.Option(help="Maximum probes per run.")
    ] = config.DEFAULT_PROBE_CAP,
    max_turns: Annotated[
        int, typer.Option(help="Maximum model turns per run.")
    ] = config.DEFAULT_MAX_TURNS,
    seed: Annotated[int, typer.Option(help="Sampling seed sent to Ollama.")] = config.DEFAULT_SEED,
    think: Annotated[bool, typer.Option("--think/--no-think", help="Qwen3 thinking mode.")] = True,
    truth: Annotated[
        str | None,
        typer.Option(help="Ground truth label for the record. The model never sees the value."),
    ] = None,
    label: Annotated[
        str | None, typer.Option(help="Short name added to the run ID, e.g. normal or svc-down.")
    ] = None,
    host: Annotated[str | None, typer.Option(help="Ollama URL.")] = None,
    toolset: Annotated[
        str, typer.Option(help="Tools offered to the model: full (Skill v1) or core (M2).")
    ] = config.DEFAULT_TOOLSET,
    schema_fallback: Annotated[
        bool,
        typer.Option(
            "--schema-fallback/--no-schema-fallback",
            help="After a printed or missing submit, ask once through the Diagnosis schema.",
        ),
    ] = True,
    verbose: Annotated[bool, typer.Option(help="Show full thinking text and commands.")] = False,
) -> None:
    """Run the Arm B agent: Skill in the system prompt, probes through the probe layer."""
    import ollama

    from .agent import (
        MODEL_ERRORS,
        Agent,
        AgentSettings,
        loaded_models,
        model_digest,
        ollama_base_url,
        ollama_version,
    )
    from .lab import container_states, docker_server_version

    console = make_console(record=True)
    try:
        skill = load_skill(skill_path)
    except SkillError as exc:
        console.print(Text(str(exc), style="red"))
        raise typer.Exit(1) from exc
    if not skill.valid:
        console.print(Text("Skill failed validation: " + "; ".join(skill.errors), style="red"))
        raise typer.Exit(1)
    try:
        target = check_url(target)
    except ProbeError as exc:
        console.print(Text(f"target rejected: {exc}", style="red"))
        raise typer.Exit(2) from exc
    if truth is not None:
        truth = truth.strip().upper()
        if truth not in config.ANSWER_LABELS:
            console.print(Text(f"unknown truth label {truth}", style="red"))
            raise typer.Exit(2)

    try:
        if docker_server_version() is None:
            raise LabError("the Docker daemon is not reachable. Start Docker Desktop.")
        states = container_states()
    except LabError as exc:
        console.print(Text(f"lab error: {exc}", style="red"))
        raise typer.Exit(3) from exc
    if states.get(config.VANTAGES["client"]) != "running":
        console.print(
            Text(
                "The client container is not running. Start the lab with: "
                "docker compose -f lab/compose.yaml up -d --build",
                style="red",
            )
        )
        raise typer.Exit(3)

    base = ollama_base_url(host)
    version = ollama_version(base)
    if version is None:
        console.print(
            Text(
                f"Ollama is not reachable at {base}. Open the Ollama app or run: ollama serve",
                style="red",
            )
        )
        raise typer.Exit(4)
    client = ollama.Client(host=base, timeout=config.REQUEST_TIMEOUT_S)
    digest = model_digest(client, model)
    if digest is None:
        console.print(Text(f"Model {model} is not pulled. Run: ollama pull {model}", style="red"))
        raise typer.Exit(4)

    run_id = make_run_id(label or "run")
    runner = ProbeRunner("client")
    if toolset not in config.TOOLSETS:
        console.print(
            Text(f"unknown toolset {toolset}; use {', '.join(config.TOOLSETS)}", style="red")
        )
        raise typer.Exit(2)
    settings = AgentSettings(
        model=model,
        target=target,
        probe_cap=probe_cap,
        max_turns=max_turns,
        seed=seed,
        think=think,
        toolset=toolset,
        schema_fallback=schema_fallback,
    )
    meta = {
        "model_digest": digest,
        "ollama_version": version,
        "ollama_host": base,
        "client_tools": tool_versions(runner.container),
        "lab_containers": states,
    }
    reporter = ConsoleReporter(console, verbose=verbose)
    record = Agent(client, runner, skill, settings, reporter).run(
        run_id, truth=truth, label=label, meta=meta
    )
    try:
        record["runtime"]["ollama_ps"] = loaded_models(client)
    except MODEL_ERRORS as exc:  # ps output is informational only
        record["runtime"]["ollama_ps"] = f"unavailable: {exc}"

    out.mkdir(parents=True, exist_ok=True)
    json_path = write_json(out / f"{run_id}.json", record)
    console.print(Text(f"record  {json_path}", style="dim"))
    console.print(Text(f"console {out / f'{run_id}.txt'} and {out / f'{run_id}.svg'}", style="dim"))
    console.save_text(str(out / f"{run_id}.txt"), clear=False)
    console.save_svg(str(out / f"{run_id}.svg"), title=f"tfi agent {run_id}")
    if record["outcome"] != "submitted":
        raise typer.Exit(1)


def main() -> None:
    app()
