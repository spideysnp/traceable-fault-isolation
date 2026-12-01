"""Parse raw dig, ping, and curl output into typed dictionaries.

Each parser takes stdout, stderr, and the exit code and returns a dict with an
``outcome`` field plus fields specific to the tool. The parsers do not raise on
unexpected input. An unknown shape produces ``outcome: "unparsed"``, and the
probe record keeps the raw text for review.

Outcome vocabulary, shared with SKILL.md:

- dig: ``answer`` (with ``status`` NOERROR, NXDOMAIN, SERVFAIL, or REFUSED),
  ``no_response``, ``error``
- ping: ``reply``, ``icmp_error``, ``no_reply``, ``resolve_error``, ``local_error``
- curl: ``connected``, ``refused``, ``connect_timeout``, ``transfer_timeout``,
  ``dns_failure``, ``host_unreachable``, ``network_unreachable``,
  ``connect_failed``, ``empty_reply``, ``recv_error``, ``tls_error``, ``error``

Small models spend reasoning on string parsing, so the model receives the
typed fields above plus a one line summary instead of raw text alone.
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any

# --------------------------------------------------------------------------- dig
# Formats follow BIND 9.16 through 9.20. Debian trixie ships BIND 9.20.

_DIG_STATUS = re.compile(r"->>HEADER<<-.*?status: ([A-Z]+)")
_DIG_FLAGS = re.compile(r"^;; flags: ([a-z ]*?);", re.M)
# ";; SERVER: 10.77.2.53#53(10.77.2.53) (UDP)". BIND 9.16 omits the transport.
_DIG_SERVER = re.compile(r"^;; SERVER: ([0-9A-Fa-f:.]+)#(\d+)\(([^)]*)\)(?: \(([A-Z]+)\))?", re.M)
_DIG_QTIME = re.compile(r"^;; Query time: (\d+) msec", re.M)
# BIND 9.18 and later report each failed attempt on a separate line.
_DIG_COMM = re.compile(r"^;; communications error to ([0-9A-Fa-f:.]+)#(\d+): (.+?)\s*$", re.M)
# A local send failure, e.g. a client without a route to the resolver.
_DIG_SETUP = re.compile(
    r"^;; (?:UDP|TCP) setup with ([0-9A-Fa-f:.]+)#(\d+)\([^)]*\) for \S+ failed: (.+?)\.?\s*$",
    re.M,
)
_DIG_QUESTION = re.compile(r"^;([^\s;]+)\s+IN\s+([A-Z0-9]+)\s*$", re.M)


def _dig_answers(stdout: str) -> list[dict[str, Any]]:
    """Read the ANSWER SECTION into name, TTL, class, type, and data fields."""
    answers: list[dict[str, Any]] = []
    in_answer = False
    for line in stdout.splitlines():
        if line.startswith(";; ANSWER SECTION:"):
            in_answer = True
            continue
        if not in_answer:
            continue
        if not line.strip() or line.startswith(";;"):
            break
        parts = line.split(None, 4)
        if len(parts) == 5:
            name, ttl, rclass, rtype, data = parts
            answers.append(
                {
                    "name": name,
                    "ttl": int(ttl) if ttl.isdigit() else ttl,
                    "class": rclass,
                    "type": rtype,
                    "data": data.strip(),
                }
            )
    return answers


def parse_dig(stdout: str, stderr: str, exit_code: int) -> dict[str, Any]:
    """Parse ``dig +time=2 +tries=1 NAME TYPE`` output.

    The ``server`` field matters for diagnosis: the field names the resolver the
    client actually queried. The server address separates a wrong resolver from a dead one.

    Args:
        stdout: Standard output from dig.
        stderr: Standard error from dig.
        exit_code: dig exit status. Status 9 means no server answered.

    Returns:
        Typed fields with ``outcome`` set to ``answer``, ``no_response``, or ``error``.
    """
    text = f"{stdout}\n{stderr}"
    result: dict[str, Any] = {
        "outcome": "unparsed",
        "status": None,
        "question": None,
        "answers": [],
        "addresses": [],
        "server": None,
        "server_port": None,
        "transport": None,
        "query_time_ms": None,
        "flags": [],
        "error": None,
    }
    question = _DIG_QUESTION.search(stdout)
    if question:
        result["question"] = {"name": question.group(1), "type": question.group(2)}
    server = _DIG_SERVER.search(text)
    if server:
        result["server"] = server.group(1)
        result["server_port"] = int(server.group(2))
        result["transport"] = server.group(4)
    comm = _DIG_COMM.findall(text)
    setup = _DIG_SETUP.findall(text)
    status = _DIG_STATUS.search(text)

    if status:
        result["outcome"] = "answer"
        result["status"] = status.group(1)
        flags = _DIG_FLAGS.search(text)
        if flags:
            result["flags"] = flags.group(1).split()
        qtime = _DIG_QTIME.search(text)
        if qtime:
            result["query_time_ms"] = int(qtime.group(1))
        result["answers"] = _dig_answers(stdout)
        result["addresses"] = [a["data"] for a in result["answers"] if a["type"] in ("A", "AAAA")]
        if comm:
            # An earlier attempt failed before a retry produced the answer.
            result["earlier_errors"] = [f"{host}#{port}: {reason}" for host, port, reason in comm]
    elif exit_code == 9 or "no servers could be reached" in text or setup:
        result["outcome"] = "no_response"
        failures = comm or setup
        if failures:
            host, port, reason = failures[-1]
            result["server"] = host
            result["server_port"] = int(port)
            result["error"] = reason
        elif "timed out" in text:
            result["error"] = "timed out"
        else:
            result["error"] = "no servers could be reached"
    else:
        result["outcome"] = "error"
        result["error"] = _last_line(stderr) or _last_line(stdout) or f"dig exited with {exit_code}"
    return result


# -------------------------------------------------------------------------- ping
# Formats follow the iputils ping from Debian. The probe layer passes -n,
# so reply and error lines carry addresses instead of reverse DNS names.

_PING_HEAD = re.compile(r"^PING (\S+) \(([0-9A-Fa-f:.]+)\)", re.M)
_PING_STATS = re.compile(r"^(\d+) packets transmitted, (\d+) (?:packets )?received(.*)$", re.M)
_PING_LOSS = re.compile(r"([\d.]+)% packet loss")
_PING_ERRS = re.compile(r"\+(\d+) errors")
_PING_DUPS = re.compile(r"\+(\d+) duplicates")
_PING_TIME = re.compile(r"time (\d+)ms")
_PING_RTT = re.compile(r"= ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms")
_PING_TTL = re.compile(r"\bttl=(\d+)")
# "From 10.77.2.1 icmp_seq=1 Destination Host Unreachable". The reporter is the
# router or host behind the ICMP error. The reporter address locates the failure.
_PING_FROM = re.compile(r"^From (\S+?)(?: \(([^)]+)\))? icmp_seq=\d+ (.+?)\s*$", re.M)
_PING_ERROR = re.compile(r"^ping: (.+?)\s*$", re.M)

_RESOLVE_ERRORS = (
    "Name or service not known",
    "Temporary failure in name resolution",
    "No address associated with hostname",
    "unknown host",
)


def parse_ping(stdout: str, stderr: str, exit_code: int) -> dict[str, Any]:
    """Parse ``ping -n -c N`` output from iputils.

    The outcome separates three failure shapes, each pointing to a different layer:
    an ICMP error names the device rejecting the packet, silent loss suggests
    a filter or a broken return path, and a local error means the client could
    not send at all.

    Args:
        stdout: Standard output from ping.
        stderr: Standard error from ping.
        exit_code: ping exit status. Status 1 means no reply; status 2 means an error.

    Returns:
        Typed fields with ``outcome`` set to ``reply``, ``icmp_error``, ``no_reply``,
        ``resolve_error``, ``local_error``, or ``error``.
    """
    text = f"{stdout}\n{stderr}"
    result: dict[str, Any] = {
        "outcome": "unparsed",
        "target": None,
        "target_ip": None,
        "transmitted": None,
        "received": None,
        "loss_pct": None,
        "errors": 0,
        "duplicates": 0,
        "rtt_ms": None,
        "ttl": None,
        "icmp_errors": [],
        "error": None,
    }
    head = _PING_HEAD.search(text)
    if head:
        result["target"] = head.group(1)
        result["target_ip"] = head.group(2)

    # Count ICMP errors per reporter and message instead of listing every sequence.
    icmp: dict[tuple[str, str], int] = {}
    for reporter_a, reporter_b, message in _PING_FROM.findall(stdout):
        reporter = reporter_b or reporter_a
        icmp[(reporter, message)] = icmp.get((reporter, message), 0) + 1
    result["icmp_errors"] = [
        {"from": reporter, "type": message, "count": count}
        for (reporter, message), count in icmp.items()
    ]

    ttl = _PING_TTL.search(stdout)
    if ttl:
        result["ttl"] = int(ttl.group(1))

    stats = _PING_STATS.search(text)
    if stats:
        tx, rx, rest = int(stats.group(1)), int(stats.group(2)), stats.group(3)
        result["transmitted"] = tx
        result["received"] = rx
        loss = _PING_LOSS.search(rest)
        result["loss_pct"] = float(loss.group(1)) if loss else None
        errs = _PING_ERRS.search(rest)
        result["errors"] = int(errs.group(1)) if errs else 0
        dups = _PING_DUPS.search(rest)
        result["duplicates"] = int(dups.group(1)) if dups else 0
        elapsed = _PING_TIME.search(rest)
        result["elapsed_ms"] = int(elapsed.group(1)) if elapsed else None
        rtt = _PING_RTT.search(text)
        if rtt:
            mn, avg, mx, mdev = (float(v) for v in rtt.groups())
            result["rtt_ms"] = {"min": mn, "avg": avg, "max": mx, "mdev": mdev}
        if rx > 0:
            result["outcome"] = "reply"
        elif result["icmp_errors"]:
            result["outcome"] = "icmp_error"
        else:
            result["outcome"] = "no_reply"
        return result

    error = _PING_ERROR.search(text)
    if error:
        message = error.group(1)
        result["error"] = message
        if any(token in message for token in _RESOLVE_ERRORS):
            result["outcome"] = "resolve_error"
        else:
            result["outcome"] = "local_error"
    elif exit_code != 0:
        result["outcome"] = "error"
        result["error"] = _last_line(stderr) or f"ping exited with {exit_code}"
    return result


# -------------------------------------------------------------------------- curl
# curl writes timing and status through ``-w %{json}`` on stdout. The verbose
# stream on stderr carries the connect error text. The JSON lacks the text:
# curl 8.x reports every connect failure as "Couldn't connect to server".

_CURL_TRYING = re.compile(r"^\*\s+Trying \[?([0-9A-Fa-f:.]+)\]?:(\d+)", re.M)
_CURL_CONNECT_FAIL = re.compile(
    r"connect to (\S+) port (\d+)(?: from \S+ port \d+)? failed: (.+?)\s*$", re.M
)
# curl exit codes for TLS handshake and certificate failures.
_TLS_EXIT_CODES = {35, 51, 53, 54, 58, 59, 60, 64, 66, 77, 80, 82, 83, 90, 91}


def _first_json_object(text: str) -> dict[str, Any]:
    """Decode the first JSON object in the text, or return an empty dict."""
    start = text.find("{")
    if start < 0:
        return {}
    try:
        obj, _ = json.JSONDecoder().raw_decode(text[start:])
    except json.JSONDecodeError:
        return {}
    return obj if isinstance(obj, dict) else {}


def _ms(value: Any) -> float | None:
    """Convert curl seconds to milliseconds."""
    try:
        return round(float(value) * 1000.0, 3)
    except (TypeError, ValueError):
        return None


def _classify_curl(code: int, tcp_ms: float | None, connect_error: str | None) -> str:
    """Map the curl exit code and connect error to one connect outcome.

    Exit 7 covers refused, unreachable, and failed connects, so the verbose error
    text decides among the three. Exit 28 splits on whether TCP connected first: a
    timeout before connect suggests a dropped SYN, and a timeout after connect
    suggests a stalled transfer such as an MTU black hole.
    """
    if code == 0:
        return "connected"
    if code == 6:
        return "dns_failure"
    if code == 7:
        reason = (connect_error or "").lower()
        if "refused" in reason:
            return "refused"
        if "no route to host" in reason:
            return "host_unreachable"
        if "network is unreachable" in reason:
            return "network_unreachable"
        if "timed out" in reason:
            return "connect_timeout"
        return "connect_failed"
    if code == 28:
        return "transfer_timeout" if (tcp_ms or 0.0) > 0.0 else "connect_timeout"
    if code == 52:
        return "empty_reply"
    if code == 56:
        return "recv_error"
    if code in _TLS_EXIT_CODES:
        return "tls_error"
    return "error"


def parse_curl(stdout: str, stderr: str, exit_code: int) -> dict[str, Any]:
    """Parse ``curl -sSv -o /dev/null -w %{json} URL`` output.

    Args:
        stdout: The ``%{json}`` write out document.
        stderr: Verbose connection log and the error line from ``-S``.
        exit_code: curl exit status, used if the JSON lacks ``exitcode``.

    Returns:
        Typed fields with the connect outcome, HTTP status, remote address, and
        a timing breakdown in milliseconds.
    """
    data = _first_json_object(stdout)
    code = data.get("exitcode", exit_code)
    if not isinstance(code, int):
        code = exit_code
    trying = _CURL_TRYING.findall(stderr)
    failures = _CURL_CONNECT_FAIL.findall(stderr)
    connect_error = failures[-1][2] if failures else None

    # curl leaves remote_ip empty after a failed connect; the "Trying" line keeps the address.
    remote_ip = data.get("remote_ip") or (trying[-1][0] if trying else None)
    remote_port = data.get("remote_port") or (int(trying[-1][1]) if trying else None)
    # curl timings are cumulative from the start of the transfer.
    timings = {
        "dns_ms": _ms(data.get("time_namelookup")),
        "tcp_connect_ms": _ms(data.get("time_connect")),
        "tls_ms": _ms(data.get("time_appconnect")),
        "first_byte_ms": _ms(data.get("time_starttransfer")),
        "total_ms": _ms(data.get("time_total")),
    }
    http_code = data.get("http_code") or data.get("response_code") or 0
    result: dict[str, Any] = {
        "outcome": _classify_curl(code, timings["tcp_connect_ms"], connect_error),
        "exit_code": code,
        "http_code": http_code if http_code else None,
        "remote_ip": remote_ip or None,
        "remote_port": remote_port or None,
        "url": data.get("url_effective") or data.get("url"),
        "scheme": data.get("scheme"),
        "http_version": data.get("http_version") or None,
        "size_download": data.get("size_download"),
        "num_connects": data.get("num_connects"),
        "timings": timings,
        "connect_error": connect_error,
        "error": data.get("errormsg") or None,
        "curl_version": data.get("curl_version"),
    }
    if not data:
        result["outcome"] = "unparsed" if code == 0 else result["outcome"]
        result["error"] = result["error"] or _last_line(stderr) or "curl wrote no JSON"
    return result


# ----------------------------------------------------------------------- summary


def _fmt_ms(value: float | None) -> str:
    """Format milliseconds with one decimal below 100 ms."""
    if value is None:
        return "?"
    return f"{value:.1f}" if value < 100 else f"{value:.0f}"


def summarize(tool: str, args: dict[str, Any], parsed: dict[str, Any]) -> str:
    """Write one line stating the probe result in plain terms.

    The console shows the line, and the model receives the line beside the
    parsed fields.
    """
    outcome = parsed.get("outcome")
    if tool == "dig":
        name = args.get("name")
        rtype = args.get("record_type", "A")
        server = parsed.get("server") or "the resolver"
        if outcome == "answer":
            status = parsed.get("status")
            if status == "NOERROR" and parsed.get("answers"):
                data = ", ".join(a["data"] for a in parsed["answers"])
                return f"NOERROR from {server}: {name} {rtype} {data}"
            if status == "NOERROR":
                return f"NOERROR from {server}, but {name} holds no {rtype} record"
            if status == "NXDOMAIN":
                return f"NXDOMAIN from {server}: {name} does not exist"
            return f"{status} from {server} for {name} {rtype}"
        if outcome == "no_response":
            return f"no DNS response from {server}: {parsed.get('error')}"
        return f"dig failed: {parsed.get('error')}"
    if tool == "ping":
        ip = parsed.get("target_ip") or args.get("host")
        tx, rx = parsed.get("transmitted"), parsed.get("received")
        if outcome == "reply":
            rtt = parsed.get("rtt_ms") or {}
            loss = parsed.get("loss_pct")
            loss_text = f"{loss:g}%" if loss is not None else "unknown"
            return (
                f"{rx}/{tx} echo replies from {ip}, {loss_text} loss, "
                f"avg {_fmt_ms(rtt.get('avg'))} ms, ttl {parsed.get('ttl')}"
            )
        if outcome == "icmp_error":
            first = parsed["icmp_errors"][0]
            return (
                f"0/{tx} echo replies from {ip}; {parsed.get('errors')} ICMP errors: "
                f"{first['type']} reported by {first['from']}"
            )
        if outcome == "no_reply":
            return f"0/{tx} echo replies from {ip}, 100% loss, no ICMP error returned"
        if outcome == "resolve_error":
            return f"ping could not resolve the name: {parsed.get('error')}"
        if outcome == "local_error":
            return f"ping could not send: {parsed.get('error')}"
        return f"ping failed: {parsed.get('error')}"
    if tool == "curl":
        ip = parsed.get("remote_ip") or "?"
        port = parsed.get("remote_port") or "?"
        t = parsed.get("timings") or {}
        if outcome == "connected":
            return (
                f"HTTP {parsed.get('http_code')} from {ip}:{port}; TCP connect "
                f"{_fmt_ms(t.get('tcp_connect_ms'))} ms, first byte "
                f"{_fmt_ms(t.get('first_byte_ms'))} ms, total {_fmt_ms(t.get('total_ms'))} ms"
            )
        if outcome == "refused":
            return (
                f"TCP connection to {ip}:{port} refused (reset) after "
                f"{_fmt_ms(t.get('total_ms'))} ms"
            )
        if outcome == "connect_timeout":
            return f"no TCP connection to {ip}:{port} within {_fmt_ms(t.get('total_ms'))} ms"
        if outcome == "transfer_timeout":
            return (
                f"TCP connected to {ip}:{port} in {_fmt_ms(t.get('tcp_connect_ms'))} ms, then no "
                f"complete response within {_fmt_ms(t.get('total_ms'))} ms "
                f"({parsed.get('size_download')} bytes received)"
            )
        if outcome == "dns_failure":
            return f"curl could not resolve the host: {parsed.get('error')}"
        if outcome in ("host_unreachable", "network_unreachable", "connect_failed"):
            reason = parsed.get("connect_error") or parsed.get("error")
            return f"TCP connect to {ip}:{port} failed: {reason}"
        return f"curl exit {parsed.get('exit_code')}: {parsed.get('error')}"
    if tool == "host_state":
        host, view = args.get("host"), args.get("view")
        if outcome != "listed":
            return f"{host} {view} failed: {parsed.get('error')}"
        if view == "sockets":
            port = parsed.get("port")
            state = parsed.get("port_state")
            others = ", ".join(parsed.get("other_service_listeners") or []) or "none"
            docker_dns = parsed.get("docker_dns_listeners") or []
            note = f"; Docker embedded DNS on {', '.join(docker_dns)}" if docker_dns else ""
            text = {
                "all_addresses": f"a socket listens on port {port} on every address",
                "one_address": f"a socket listens on port {port} on one address only",
                "loopback_only": f"port {port} listens on the loopback address only",
                "none": f"no socket listens on port {port}",
            }.get(state, str(state))
            return f"{host} sockets: {text}; other service listeners: {others}{note}"
        cover = parsed.get("route_to") or {}
        pieces = [
            f"route to {name} {item['address']}: {item['route'] or 'missing'}"
            for name, item in cover.items()
        ]
        count = len(parsed.get("routes", []))
        return f"{host} routes: {count} entries; " + "; ".join(pieces)
    return str(outcome)


def _last_line(text: str) -> str:
    """Return the last line with content, or an empty string."""
    lines = [line.strip() for line in (text or "").splitlines() if line.strip()]
    return lines[-1] if lines else ""


# ------------------------------------------------------------------ host state
#
# Read only views of a lab host: listening TCP sockets and the routing table. The
# web image runs busybox (netstat -ltn, netstat -rn); the client image runs
# iproute2 (ss -ltn, ip route show). Both parsers accept both formats.

_LISTEN_ADDR = re.compile(r"^(?P<addr>\[?[0-9a-fA-F:.*]*\]?):(?P<port>\d+|\*)$")


def _split_addr(text: str) -> tuple[str, int | None]:
    match = _LISTEN_ADDR.match(text)
    if not match:
        return text, None
    port = match.group("port")
    addr = match.group("addr").strip("[]") or "*"
    return addr, int(port) if port.isdigit() else None


def parse_sockets(stdout: str, stderr: str, exit_code: int) -> dict[str, Any]:
    """Parse ``netstat -ltn`` or ``ss -ltn`` into listening TCP sockets."""
    listeners: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        fields = line.split()
        if not fields:
            continue
        if fields[0] in ("tcp", "tcp6") and len(fields) >= 6 and fields[-1] == "LISTEN":
            local = fields[3]  # netstat: Proto Recv-Q Send-Q Local Foreign State
        elif fields[0] == "LISTEN" and len(fields) >= 4:
            local = fields[3]  # ss: State Recv-Q Send-Q Local Peer
        else:
            continue
        addr, port = _split_addr(local)
        if addr in ("0.0.0.0", "::", "*"):
            scope = "all_addresses"
        elif addr.startswith("127.") or addr == "::1":
            scope = "loopback_only"
        else:
            scope = "one_address"
        listeners.append({"address": addr, "port": port, "scope": scope})
    out: dict[str, Any] = {
        "outcome": "listed" if exit_code == 0 else "error",
        "listeners": listeners,
        "exit_code": exit_code,
    }
    if exit_code != 0:
        out["error"] = _last_line(stderr) or f"exit {exit_code}"
    return out


def port_state(parsed: dict[str, Any], port: int) -> str:
    """Name the listener state of one port: all_addresses, loopback_only, one_address, none."""
    scopes = {item["scope"] for item in parsed.get("listeners", []) if item["port"] == port}
    for scope in ("all_addresses", "one_address", "loopback_only"):
        if scope in scopes:
            return scope
    return "none"


def parse_routes(stdout: str, stderr: str, exit_code: int) -> dict[str, Any]:
    """Parse ``ip route show`` or ``netstat -rn`` into prefix, gateway, and device rows."""
    routes: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        fields = line.split()
        if not fields or fields[0] in ("Kernel", "Destination"):
            continue
        if len(fields) >= 8 and re.match(r"^\d+\.\d+\.\d+\.\d+$", fields[0]):
            # netstat -rn: Destination Gateway Genmask Flags MSS Window irtt Iface
            try:
                net = ipaddress.ip_network(f"{fields[0]}/{fields[2]}", strict=False)
            except ValueError:
                continue
            gateway = None if fields[1] == "0.0.0.0" else fields[1]
            routes.append({"prefix": str(net), "via": gateway, "dev": fields[-1]})
            continue
        prefix = fields[0]
        if prefix == "default":
            prefix = "0.0.0.0/0"
        try:
            net = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            continue
        row: dict[str, Any] = {"prefix": str(net), "via": None, "dev": None}
        for key in ("via", "dev"):
            if key in fields[:-1]:
                row[key] = fields[fields.index(key) + 1]
        routes.append(row)
    out: dict[str, Any] = {
        "outcome": "listed" if exit_code == 0 else "error",
        "routes": routes,
        "exit_code": exit_code,
    }
    if exit_code != 0:
        out["error"] = _last_line(stderr) or f"exit {exit_code}"
    return out


def route_for(parsed: dict[str, Any], address: str) -> dict[str, Any] | None:
    """Return the longest prefix route covering the address, or None."""
    ip = ipaddress.ip_address(address)
    best = None
    for row in parsed.get("routes", []):
        net = ipaddress.ip_network(row["prefix"])
        if ip in net and (
            best is None or net.prefixlen > ipaddress.ip_network(best["prefix"]).prefixlen
        ):
            best = row
    return best
