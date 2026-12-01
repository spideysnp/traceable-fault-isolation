"""Probe layer: allowlisted dig, ping, and curl inside a lab container.

Commands run through ``docker exec`` with argument lists, so no command passes
through a shell and no argument can inject one. An allowlist accepts only lab
names and lab addresses before Docker runs. Every result carries a probe ID, a
UTC timestamp, the exact command, the raw output, and parsed fields, so a
reviewer can rerun any probe by hand and compare the output.
"""

from __future__ import annotations

import base64
import ipaddress
import re
import shlex
import subprocess
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from . import config, wire
from .parsers import (
    parse_curl,
    parse_dig,
    parse_ping,
    parse_routes,
    parse_sockets,
    port_state,
    route_for,
    summarize,
)
from .records import utc_now


class ProbeError(ValueError):
    """The request falls outside the allowlist or carries invalid arguments."""


class LabError(RuntimeError):
    """Docker or a lab container is unavailable."""


# ------------------------------------------------------------------ allowlist

# RFC 1123 hostname: labels of letters, digits, and inner hyphens. A leading
# hyphen fails the pattern, so a target such as "-f" cannot pass as a tool option.
_HOSTNAME = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
DIG_TYPES = ("A", "AAAA", "CNAME", "NS", "SOA", "TXT")
PING_MAX_COUNT = 5  # five echo requests bound a ping probe to a few seconds
BOUNDARY = f"names under {config.LAB_DOMAIN} and IPv4 addresses in {config.LAB_NET}"


def check_host(host: Any) -> str:
    """Return the normalized host if the host sits inside the lab boundary.

    Args:
        host: A name under ``tfi.test`` or an IPv4 address in ``10.77.0.0/16``.

    Raises:
        ProbeError: The host lies outside the lab boundary or fails the name rules.
    """
    if not isinstance(host, str) or not host.strip():
        raise ProbeError("host must be a non empty string")
    value = host.strip().lower().rstrip(".")
    # ip_address rejects octets with leading zeros, so "010.077.2.80" falls through
    # to the name check and fails there.
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        address = None
    if address is not None:
        if address.version == 4 and address in config.LAB_NET:
            return str(address)
        raise ProbeError(f"{host} lies outside the lab boundary; allowed targets: {BOUNDARY}")
    in_zone = value == config.LAB_DOMAIN or value.endswith("." + config.LAB_DOMAIN)
    if _HOSTNAME.match(value) and in_zone:
        return value
    raise ProbeError(f"{host} lies outside the lab boundary; allowed targets: {BOUNDARY}")


def check_address(host: Any) -> str:
    """Return a lab IPv4 address. A name fails, because dig ``@server`` needs an address."""
    value = check_host(host)
    try:
        ipaddress.ip_address(value)
    except ValueError as exc:
        raise ProbeError(f"{host} must be an IPv4 address in {config.LAB_NET}") from exc
    return value


def check_url(url: Any) -> str:
    """Return a normalized http or https URL with a host inside the lab boundary.

    The normalized URL drops any fragment and lowercases the host. Credentials,
    whitespace, and schemes other than http and https fail.

    Raises:
        ProbeError: The URL fails one of the rules above.
    """
    if not isinstance(url, str) or not url.strip():
        raise ProbeError("url must be a non empty string")
    raw = url.strip()
    if any(ch.isspace() or ord(ch) < 32 for ch in raw):
        raise ProbeError("url must not contain whitespace or control characters")
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https"):
        raise ProbeError("url must start with http:// or https://")
    if parts.username or parts.password:
        raise ProbeError("url must not carry credentials")
    if not parts.hostname:
        raise ProbeError("url needs a host")
    host = check_host(parts.hostname)
    try:
        port = parts.port
    except ValueError as exc:
        raise ProbeError("url carries an invalid port") from exc
    netloc = host if port is None else f"{host}:{port}"
    return urlunsplit((parts.scheme, netloc, parts.path or "/", parts.query, ""))


# ------------------------------------------------------------------- executor


@dataclass
class ExecResult:
    """Raw result of one command inside a container."""

    exit_code: int
    stdout: str
    stderr: str
    duration_ms: float


# Signature of docker_exec. Tests pass a fake executor with canned output.
Executor = Callable[[str, list[str], float], ExecResult]

# stderr markers from the Docker CLI itself. A match means Docker failed, so the
# text must not reach the model as probe output.
_DOCKER_FAILURES = (
    "Error response from daemon",
    "No such container",
    "is not running",
    "Cannot connect to the Docker daemon",
    "failed to connect to the docker API",
    "error during connect",
    "OCI runtime exec failed",
    "executable file not found",
)
# docker exec reserves 126 (command not invokable) and 127 (command not found).
_DOCKER_EXIT_CODES = (125, 126, 127)
LAB_HINT = "Start the lab with: docker compose -f lab/compose.yaml up -d --build"


def _text(value: Any) -> str:
    """Decode subprocess output. A timeout leaves bytes even under ``text=True``."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def docker_exec(container: str, argv: list[str], timeout: float) -> ExecResult:
    """Run argv inside the container with ``docker exec``. No shell takes part.

    A failing tool returns a normal result, because a failed probe is evidence.
    A failure of Docker itself raises instead.

    Args:
        container: Container name, e.g. ``tfi-client``.
        argv: Command and arguments, passed through unchanged.
        timeout: Seconds before the Python side stops waiting. Each tool carries
            a shorter timeout, so the guard fires only on a hung command.

    Raises:
        LabError: Docker is missing, the daemon is down, or the container is missing.
    """
    full = ["docker", "exec", container, *argv]
    start = time.perf_counter()
    try:
        proc = subprocess.run(
            full,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise LabError("docker CLI not found on PATH. Install and start Docker Desktop.") from exc
    except subprocess.TimeoutExpired as exc:
        elapsed = (time.perf_counter() - start) * 1000.0
        note = f"\ntfi: probe stopped after {timeout:g} s"
        return ExecResult(124, _text(exc.stdout), _text(exc.stderr) + note, elapsed)
    elapsed = (time.perf_counter() - start) * 1000.0
    docker_marker = any(marker in proc.stderr for marker in _DOCKER_FAILURES)
    if proc.returncode in _DOCKER_EXIT_CODES or (proc.returncode != 0 and docker_marker):
        detail = proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else "docker failed"
        raise LabError(f"{detail}. {LAB_HINT}")
    return ExecResult(proc.returncode, proc.stdout, proc.stderr, elapsed)


# --------------------------------------------------------------------- probes


@dataclass
class ProbeResult:
    """One executed probe: request, exact command, raw output, and parsed fields."""

    id: str  # P01, P02, and so on, in run order
    tool: str
    vantage: str
    container: str
    args: dict[str, Any]  # normalized arguments after allowlist checks
    argv: list[str]  # command inside the container
    command: str  # full docker exec command, quoted for a shell, to rerun by hand
    started_at: str
    duration_ms: float  # wall time, including docker exec overhead
    exit_code: int
    stdout: str
    stderr: str
    parsed: dict[str, Any]
    summary: str
    attachments: dict[str, Any] | None = None  # e.g. the wire probe pcap, base64

    def to_dict(self) -> dict[str, Any]:
        """Return the full record for the run log."""
        return asdict(self)

    def for_model(self, probes_used: int | None = None, probe_cap: int | None = None) -> dict:
        """Return the compact view the model reads.

        The view leads with the probe ID, the summary, and the parsed fields. dig and
        ping add a trimmed raw excerpt; curl adds only the error line, because the
        verbose stream is long and the parsed fields already carry the timing.
        """
        view: dict[str, Any] = {
            "probe_id": self.id,
            "tool": self.tool,
            "vantage": self.vantage,
            "command": shlex.join(self.argv),
            "exit_code": self.exit_code,
            "summary": self.summary,
            "result": _compact(self.parsed, drop=("curl_version", "url")),
        }
        if self.tool in ("dig", "ping", "host_state"):
            view["output"] = _trim((self.stdout + "\n" + self.stderr).strip(), 1500)
        elif self.tool == "wire":
            view["result"] = _compact(self.parsed, drop=("icmp_echo", "packets"))
            lines = (self.attachments or {}).get("key_lines") or self.stdout.splitlines()
            view["output"] = _trim("\n".join(lines).strip(), 2400)
        elif self.stderr.strip():
            errors = [line for line in self.stderr.splitlines() if line.startswith("curl:")]
            if errors:
                view["output"] = errors[-1]
        if probes_used is not None and probe_cap is not None:
            view["probes_used"] = probes_used
            view["probes_left"] = max(probe_cap - probes_used, 0)
        return view


def _compact(value: Any, drop: tuple[str, ...] = ()) -> Any:
    """Drop empty values and named keys to keep the model view short."""
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if key in drop or item is None or item == [] or item == {}:
                continue
            out[key] = _compact(item, drop)
        return out
    if isinstance(value, list):
        return [_compact(item, drop) for item in value]
    return value


def _trim(text: str, limit: int) -> str:
    """Cut text at the limit and name the location of the full text."""
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n[output trimmed at {limit} characters; the run record keeps all]"


_PARSERS = {
    "dig": parse_dig,
    "ping": parse_ping,
    "curl": parse_curl,
    "sockets": parse_sockets,
    "routes": parse_routes,
}

_IFACE = re.compile(r"^\d+:\s+(?P<dev>[^\s@]+)\S*\s+inet\s+(?P<addr>\d+\.\d+\.\d+\.\d+)/", re.M)

# Signature of the live capture factory: (container, image, interface) -> capture object
# with start() -> bool and stop() -> wire.Capture. Tests pass a fake with a saved pcap.
CaptureFactory = Callable[[str, str, str], Any]


class ProbeRunner:
    """Validates requests, runs each request in the vantage container, and numbers results."""

    tools = config.TOOLSETS["full"]

    def __init__(
        self,
        vantage: str = "client",
        executor: Executor | None = None,
        timeout: float = 30.0,
        first_id: int = 1,
        capture_factory: CaptureFactory | None = None,
        target_port: int = 80,
    ) -> None:
        """Bind the runner to one vantage.

        Args:
            vantage: Vantage name from ``config.VANTAGES``. M1 supports ``client``.
            executor: Command runner. Defaults to ``docker_exec``.
            timeout: Python side guard per probe, in seconds.
            first_id: Number for the first probe ID.
            capture_factory: Live capture for the wire probe. Defaults to
                ``wire.LiveCapture``.
            target_port: Service port the host state summary reports on.

        Raises:
            ProbeError: The vantage is unknown.
        """
        if vantage not in config.VANTAGES:
            supported = ", ".join(sorted(config.VANTAGES))
            raise ProbeError(f"unknown vantage {vantage!r}; supported: {supported}")
        self.vantage = vantage
        self.container = config.VANTAGES[vantage]
        self._exec = executor or docker_exec
        self.timeout = timeout
        self._next = first_id
        self.history: list[ProbeResult] = []
        self._capture_factory = capture_factory or wire.LiveCapture
        self.target_port = target_port
        self._iface: tuple[str, str] | None = None

    def build(self, tool: str, args: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
        """Validate arguments and return the normalized arguments and the argv list.

        Raises:
            ProbeError: The tool is unknown, or an argument fails the allowlist.
        """
        args = dict(args or {})
        if tool == "dig":
            name = check_host(args.get("name"))
            try:
                ipaddress.ip_address(name)
            except ValueError:
                pass
            else:
                # dig on an address queries an A record named after the address.
                raise ProbeError("dig needs a hostname; use ping or curl for an address")
            rtype = str(args.get("record_type") or "A").strip().upper()
            if rtype not in DIG_TYPES:
                raise ProbeError(f"record_type must be one of {', '.join(DIG_TYPES)}")
            server = args.get("server")
            clean: dict[str, Any] = {"name": name, "record_type": rtype}
            # +time=2: wait 2 s per attempt. +tries=1: one attempt, so a dead
            # resolver shows up as one clean timeout instead of a slow retry chain.
            argv = ["dig", "+time=2", "+tries=1"]
            if server not in (None, ""):
                clean["server"] = check_address(server)
                argv.append(f"@{clean['server']}")
            argv += [name, rtype]
            return clean, argv
        if tool == "ping":
            host = check_host(args.get("host"))
            try:
                count = int(args.get("count", 3))
            except (TypeError, ValueError) as exc:
                raise ProbeError("count must be an integer from 1 to 5") from exc
            count = min(max(count, 1), PING_MAX_COUNT)
            # -n: print addresses, so a broken resolver cannot slow each reply line.
            # -i 0.2: send every 0.2 s instead of every second.
            # -W 2: wait at most 2 s for each reply.
            argv = ["ping", "-n", "-c", str(count), "-i", "0.2", "-W", "2", host]
            return {"host": host, "count": count}, argv
        if tool == "curl":
            url = check_url(args.get("url"))
            # -sS: hide the progress meter, keep errors. -v: write the connect error
            #   text, e.g. "Connection refused", absent from the JSON.
            # -g: turn off URL globbing, so brackets cannot expand into extra requests.
            # -o /dev/null: discard the body; the probe measures reachability.
            # --noproxy '*': connect directly even if the container inherits proxy
            #   variables from the Docker host.
            # --connect-timeout 5 and --max-time 10: separate a dropped SYN from a
            #   transfer stalling after connect.
            # -w %{json}: write status, addresses, and timings as one JSON object.
            argv = [
                "curl", "-sSv", "-g", "-o", "/dev/null", "--noproxy", "*",
                "--connect-timeout", "5", "--max-time", "10", "-w", "%{json}", url,
            ]  # fmt: skip
            return {"url": url}, argv
        if tool == "wire":
            # The wire probe captures packets while curl fetches the URL once.
            _, argv = self.build("curl", args)
            return {"url": check_url(args.get("url"))}, argv
        if tool == "host_state":
            host = str(args.get("host") or "").strip().lower()
            view = str(args.get("view") or "").strip().lower()
            if host not in config.STATE_HOSTS:
                raise ProbeError(f"host must be one of {', '.join(config.STATE_HOSTS)}")
            if view not in config.STATE_VIEWS:
                raise ProbeError(f"view must be one of {', '.join(config.STATE_VIEWS)}")
            return {"host": host, "view": view}, list(config.STATE_COMMANDS[(host, view)])
        raise ProbeError(f"unknown tool {tool!r}; available: {', '.join(self.tools)}")

    def run(self, tool: str, args: dict[str, Any]) -> ProbeResult:
        """Validate, execute, parse, and number one probe.

        Validation runs first, so a rejected request consumes no probe ID.

        Raises:
            ProbeError: The request fails the allowlist.
            LabError: Docker or the vantage container is unavailable.
        """
        clean, argv = self.build(tool, args)
        if tool == "wire":
            iface, client_addr = self._interface()
        probe_id = f"P{self._next:02d}"
        self._next += 1
        started = utc_now()
        if tool == "wire":
            result = self._run_wire(probe_id, started, clean, argv, iface, client_addr)
            self.history.append(result)
            return result
        container = self.container
        vantage = self.vantage
        if tool == "host_state":
            container = config.STATE_HOSTS[clean["host"]]
            vantage = clean["host"]
        raw = self._exec(container, argv, self.timeout)
        if tool == "host_state":
            parsed = _PARSERS[clean["view"]](raw.stdout, raw.stderr, raw.exit_code)
            parsed.update(self._state_facts(clean, parsed))
        else:
            parsed = _PARSERS[tool](raw.stdout, raw.stderr, raw.exit_code)
        full = ["docker", "exec", container, *argv]
        result = ProbeResult(
            id=probe_id,
            tool=tool,
            vantage=vantage,
            container=container,
            args=clean,
            argv=argv,
            command=shlex.join(full),
            started_at=started,
            duration_ms=round(raw.duration_ms, 1),
            exit_code=raw.exit_code,
            stdout=raw.stdout,
            stderr=raw.stderr,
            parsed=parsed,
            summary=summarize(tool, clean, parsed),
        )
        self.history.append(result)
        return result

    # -- host state ---------------------------------------------------------------

    def _state_facts(self, clean: dict[str, Any], parsed: dict[str, Any]) -> dict[str, Any]:
        """Add the facts a diagnosis needs: the service port state, or routes to the peers."""
        if parsed.get("outcome") != "listed":
            return {}
        if clean["view"] == "sockets":
            service = [
                item for item in parsed["listeners"] if item["address"] != config.DOCKER_DNS_ADDR
            ]
            return {
                "port": self.target_port,
                "port_state": port_state(parsed, self.target_port),
                "other_service_listeners": [
                    f"{item['address']}:{item['port']}"
                    for item in service
                    if item["port"] != self.target_port
                ],
                "docker_dns_listeners": [
                    f"{item['address']}:{item['port']}"
                    for item in parsed["listeners"]
                    if item["address"] == config.DOCKER_DNS_ADDR
                ],
            }
        peers = (
            {"client": config.LAB_CLIENT}
            if clean["host"] == "web"
            else {"web": config.LAB_WEB, "resolver": config.LAB_RESOLVER}
        )
        cover = {}
        for name, address in peers.items():
            row = route_for(parsed, address)
            cover[name] = {"address": address, "route": row["prefix"] if row else None}
        return {"route_to": cover}

    # -- wire -----------------------------------------------------------------------

    def _interface(self) -> tuple[str, str]:
        """Return the lab interface and address of the vantage, from ``ip -o -4 addr``.

        The address survives a flushed routing table, so the probe still finds the
        interface when the client has no route at all.
        """
        if self._iface is None:
            raw = self._exec(self.container, ["ip", "-o", "-4", "addr", "show"], self.timeout)
            for match in _IFACE.finditer(raw.stdout):
                if ipaddress.ip_address(match.group("addr")) in config.LAB_NET:
                    self._iface = (match.group("dev"), match.group("addr"))
                    break
            else:
                self._iface = ("eth0", config.LAB_CLIENT)
        return self._iface

    def _run_wire(
        self,
        probe_id: str,
        started: str,
        clean: dict[str, Any],
        argv: list[str],
        iface: str,
        client_addr: str,
    ) -> ProbeResult:
        """Capture on the vantage interface while curl runs once, then classify the packets."""
        capture = self._capture_factory(self.container, config.INJECTOR_IMAGE, iface)
        listening = capture.start()
        raw = self._exec(self.container, argv, self.timeout)
        cap = capture.stop()
        curl = parse_curl(raw.stdout, raw.stderr, raw.exit_code)
        parts = urlsplit(clean["url"])
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
        named = not re.match(r"^\d+\.\d+\.\d+\.\d+$", host)
        error = None
        packets: list[dict[str, Any]] = []
        if not listening:
            error = (
                "capture did not start: " + (cap.stderr.strip().splitlines() or ["no output"])[-1]
            )
        else:
            try:
                packets = wire.packets_from_pcap(cap.pcap)
            except wire.WireError as exc:
                error = str(exc)
        if error:
            parsed: dict[str, Any] = {"verdict": "capture_failed", "error": error}
        else:
            parsed = wire.analyze(
                packets,
                client=client_addr,
                name=host if named else None,
                port=port,
                lab_resolver=config.LAB_RESOLVER,
            )
        parsed["curl"] = {
            k: curl.get(k)
            for k in ("outcome", "connect_error", "error", "http_code", "remote_ip")
            if curl.get(k) not in (None, "")
        }
        parsed["curl"]["total_ms"] = (curl.get("timings") or {}).get("total_ms")
        parsed["interface"] = iface
        summary = (
            f"wire capture failed ({error}); curl outcome {curl.get('outcome')}"
            if error
            else wire.summary_line(parsed)
        )
        lines = "\n".join(wire.render(p) for p in packets)
        full = ["docker", "exec", self.container, *argv]
        return ProbeResult(
            id=probe_id,
            tool="wire",
            vantage=self.vantage,
            container=self.container,
            args=clean,
            argv=argv,
            command=shlex.join(cap.argv) + " & " + shlex.join(full),
            started_at=started,
            duration_ms=round(raw.duration_ms, 1),
            exit_code=raw.exit_code,
            stdout=lines,
            stderr=(cap.stderr + "\n" + raw.stderr).strip(),
            parsed=parsed,
            summary=summary,
            attachments={
                "pcap_b64": base64.b64encode(cap.pcap).decode("ascii"),
                "pcap_bytes": len(cap.pcap),
                "capture_argv": cap.argv,
                "key_lines": wire.key_lines(packets, client_addr, port),
            },
        )

    @property
    def ids(self) -> list[str]:
        """Probe IDs executed so far, in order."""
        return [probe.id for probe in self.history]


def tool_versions(container: str = "tfi-client", executor: Executor | None = None) -> dict:
    """Return the version line of each probe tool inside the container, for run records."""
    run = executor or docker_exec
    commands = {"dig": ["dig", "-v"], "ping": ["ping", "-V"], "curl": ["curl", "--version"]}
    versions: dict[str, str] = {}
    for tool, argv in commands.items():
        try:
            raw = run(container, argv, 10.0)
        except LabError as exc:
            versions[tool] = f"unavailable: {exc}"
            continue
        # dig prints the version on stderr; ping and curl print on stdout.
        text = (raw.stdout.strip() or raw.stderr.strip()).splitlines()
        versions[tool] = text[0].strip() if text else f"exit {raw.exit_code}"
    return versions
