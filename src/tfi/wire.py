"""Wire probe: packet evidence for one request from the client, decoded and classified.

The socket API folds distinct network events into a few error codes. curl reports
the same EHOSTUNREACH for an unanswered ARP request, an ICMP host unreachable, and
an ICMP administratively prohibited reject. dig reports the same timeout for a
silent resolver and for a lost query. The wire probe records the packets on the
client interface while curl fetches one URL, then classifies the exchange from the
packets themselves:

- ARP resolution of each next hop: resolved, unanswered, or served from the cache
- each DNS query: answered with a response code, rejected with ICMP, or unanswered
- each TCP connection attempt: SYN-ACK, RST, ICMP reject by type and code, or silence

The decoder reads classic pcap files with the Python standard library only, so the
same code analyzes a live capture and a capture saved by the experiment runner
(``tfi wire analyze capture.pcap``).
"""

from __future__ import annotations

import ipaddress
import struct
import subprocess
import threading
import time
import uuid
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

# ------------------------------------------------------------------- pcap file


class WireError(ValueError):
    """The capture is missing, unreadable, or in an unsupported format."""


LINK_ETHERNET = 1
LINK_LINUX_SLL = 113
LINK_LINUX_SLL2 = 276
_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", False),
    b"\xa1\xb2\xc3\xd4": (">", False),
    b"\x4d\x3c\xb2\xa1": ("<", True),
    b"\xa1\xb2\x3c\x4d": (">", True),
}


def read_pcap(data: bytes) -> tuple[int, list[tuple[float, bytes]]]:
    """Split a classic pcap file into the link type and (timestamp, frame) pairs.

    A capture stopped mid write can end with a partial record; the reader drops
    the partial record and keeps every complete frame.

    Raises:
        WireError: The bytes hold no pcap header, or the file uses pcapng.
    """
    if len(data) < 24:
        raise WireError("capture holds no pcap header (fewer than 24 bytes)")
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        raise WireError("pcapng is not supported; write captures with tcpdump -w")
    if data[:4] not in _MAGIC:
        raise WireError("capture does not start with a pcap magic number")
    endian, nano = _MAGIC[data[:4]]
    linktype = struct.unpack(endian + "I", data[20:24])[0] & 0x0FFFFFFF
    scale = 1e9 if nano else 1e6
    frames: list[tuple[float, bytes]] = []
    offset = 24
    while offset + 16 <= len(data):
        sec, frac, incl, _orig = struct.unpack(endian + "IIII", data[offset : offset + 16])
        offset += 16
        frame = data[offset : offset + incl]
        offset += incl
        if len(frame) < incl:
            break
        frames.append((sec + frac / scale, frame))
    return linktype, frames


# --------------------------------------------------------------------- decoding

ICMP_UNREACH_CODES = {
    0: "network unreachable",
    1: "host unreachable",
    2: "protocol unreachable",
    3: "port unreachable",
    4: "fragmentation needed and DF set",
    6: "destination network unknown",
    7: "destination host unknown",
    9: "network administratively prohibited",
    10: "host administratively prohibited",
    13: "communication administratively prohibited",
}
DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 16: "TXT", 28: "AAAA", 41: "OPT"}


def _ip(raw: bytes) -> str:
    return str(ipaddress.IPv4Address(raw))


def _mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def _link(linktype: int, frame: bytes) -> tuple[int, bytes] | None:
    """Return (ethertype, network layer bytes) for one frame, or None."""
    if linktype == LINK_ETHERNET:
        if len(frame) < 14:
            return None
        ethertype = struct.unpack("!H", frame[12:14])[0]
        payload = frame[14:]
        if ethertype == 0x8100 and len(payload) >= 4:  # 802.1Q tag
            ethertype = struct.unpack("!H", payload[2:4])[0]
            payload = payload[4:]
        return ethertype, payload
    if linktype == LINK_LINUX_SLL:
        if len(frame) < 16:
            return None
        return struct.unpack("!H", frame[14:16])[0], frame[16:]
    if linktype == LINK_LINUX_SLL2:
        if len(frame) < 20:
            return None
        return struct.unpack("!H", frame[0:2])[0], frame[20:]
    raise WireError(f"link type {linktype} is not supported; capture on an Ethernet interface")


def _dns_name(msg: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    """Read a DNS name with compression pointers. Returns the name and the next offset."""
    labels: list[str] = []
    jumped_end: int | None = None
    while True:
        if offset >= len(msg) or depth > 10:
            raise ValueError("truncated name")
        length = msg[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            pointer = struct.unpack("!H", msg[offset : offset + 2])[0] & 0x3FFF
            if jumped_end is None:
                jumped_end = offset + 2
            offset = pointer
            depth += 1
            continue
        labels.append(msg[offset + 1 : offset + 1 + length].decode("ascii", "replace"))
        offset += 1 + length
    name = ".".join(labels) + "."
    return name, (jumped_end if jumped_end is not None else offset)


def decode_dns(msg: bytes) -> dict[str, Any] | None:
    """Decode the header, first question, and A or AAAA answers of a DNS message."""
    if len(msg) < 12:
        return None
    ident, flags, qd, an, _ns, _ar = struct.unpack("!6H", msg[:12])
    out: dict[str, Any] = {
        "id": ident,
        "response": bool(flags & 0x8000),
        "rcode": DNS_RCODES.get(flags & 0x000F, str(flags & 0x000F)),
        "answers": [],
    }
    try:
        offset = 12
        if qd:
            name, offset = _dns_name(msg, offset)
            qtype = struct.unpack("!H", msg[offset : offset + 2])[0]
            out["qname"] = name
            out["qtype"] = DNS_TYPES.get(qtype, str(qtype))
            offset += 4
        for _ in range(an):
            _name, offset = _dns_name(msg, offset)
            rtype, _cls, ttl, rdlen = struct.unpack("!HHIH", msg[offset : offset + 10])
            offset += 10
            rdata = msg[offset : offset + rdlen]
            offset += rdlen
            if rtype == 1 and rdlen == 4:
                out["answers"].append({"type": "A", "data": _ip(rdata), "ttl": ttl})
            elif rtype == 28 and rdlen == 16:
                out["answers"].append(
                    {"type": "AAAA", "data": str(ipaddress.IPv6Address(rdata)), "ttl": ttl}
                )
    except (ValueError, struct.error):
        out["truncated"] = True
    return out


def _decode_l4(proto: int, data: bytes) -> dict[str, Any]:
    """Decode the start of a TCP or UDP header: enough for ports, flags, and payload."""
    if proto == 6 and len(data) >= 14:
        sport, dport, seq, ack = struct.unpack("!HHII", data[:12])
        offset_flags = struct.unpack("!H", data[12:14])[0]
        header_len = (offset_flags >> 12) * 4
        flags = offset_flags & 0x01FF
        out = {
            "sport": sport,
            "dport": dport,
            "seq": seq,
            "ack": ack,
            "flags": "".join(
                letter
                for bit, letter in ((0x02, "S"), (0x01, "F"), (0x04, "R"), (0x08, "P"), (0x10, "."))
                if flags & bit
            ),
            "syn": bool(flags & 0x02),
            "ack_flag": bool(flags & 0x10),
            "rst": bool(flags & 0x04),
            "fin": bool(flags & 0x01),
        }
        if len(data) >= 16:
            out["window"] = struct.unpack("!H", data[14:16])[0]
        payload = data[header_len:] if header_len >= 20 else b""
        out["payload_len"] = len(payload)
        if payload.startswith(b"HTTP/"):
            line = payload.split(b"\r\n", 1)[0].decode("ascii", "replace")
            out["http_status_line"] = line
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                out["http_status"] = int(parts[1])
        return out
    if proto == 17 and len(data) >= 8:
        sport, dport = struct.unpack("!HH", data[:4])
        out = {"sport": sport, "dport": dport}
        if 53 in (sport, dport):
            dns = decode_dns(data[8:])
            if dns is not None:
                out["dns"] = dns
        return out
    if proto in (6, 17) and len(data) >= 4:  # ICMP quotes only 8 bytes of the header
        sport, dport = struct.unpack("!HH", data[:4])
        return {"sport": sport, "dport": dport}
    return {}


_PROTO = {1: "icmp", 6: "tcp", 17: "udp"}


def _decode_ipv4(data: bytes) -> dict[str, Any] | None:
    if len(data) < 20 or data[0] >> 4 != 4:
        return None
    ihl = (data[0] & 0x0F) * 4
    total = struct.unpack("!H", data[2:4])[0]
    ident = struct.unpack("!H", data[4:6])[0]
    ttl, proto = data[8], data[9]
    body = data[ihl : max(total, ihl)] if total else data[ihl:]
    pkt: dict[str, Any] = {
        "kind": "ipv4",
        "src": _ip(data[12:16]),
        "dst": _ip(data[16:20]),
        "ttl": ttl,
        "ip_id": ident,
        "df": bool(struct.unpack("!H", data[6:8])[0] & 0x4000),
        "proto": _PROTO.get(proto, str(proto)),
    }
    if proto == 1 and len(body) >= 4:
        icmp_type, code = body[0], body[1]
        pkt["icmp_type"], pkt["icmp_code"] = icmp_type, code
        if icmp_type in (0, 8) and len(body) >= 8:
            pkt["echo_id"], pkt["echo_seq"] = struct.unpack("!HH", body[4:8])
        if icmp_type in (3, 11) and len(body) >= 28:
            inner = body[8:]
            inner_ihl = (inner[0] & 0x0F) * 4
            inner_proto = inner[9]
            pkt["quoted"] = {
                "src": _ip(inner[12:16]),
                "dst": _ip(inner[16:20]),
                "proto": _PROTO.get(inner_proto, str(inner_proto)),
                **_decode_l4(inner_proto, inner[inner_ihl : inner_ihl + 8]),
            }
            if inner_proto == 1 and len(inner) >= inner_ihl + 8:
                pkt["quoted"]["echo_id"] = struct.unpack(
                    "!H", inner[inner_ihl + 4 : inner_ihl + 6]
                )[0]
        return pkt
    pkt.update(_decode_l4(proto, body))
    return pkt


def decode(linktype: int, frames: list[tuple[float, bytes]]) -> list[dict[str, Any]]:
    """Decode frames into packet dictionaries with times relative to the first frame in ms."""
    packets: list[dict[str, Any]] = []
    start = frames[0][0] if frames else 0.0
    for ts, frame in frames:
        link = _link(linktype, frame)
        if link is None:
            continue
        ethertype, payload = link
        t_ms = round((ts - start) * 1000.0, 3)
        if ethertype == 0x0806 and len(payload) >= 28:
            op = struct.unpack("!H", payload[6:8])[0]
            packets.append(
                {
                    "t_ms": t_ms,
                    "kind": "arp",
                    "op": {1: "request", 2: "reply"}.get(op, str(op)),
                    "sender_mac": _mac(payload[8:14]),
                    "sender_ip": _ip(payload[14:18]),
                    "target_ip": _ip(payload[24:28]),
                }
            )
        elif ethertype == 0x0800:
            pkt = _decode_ipv4(payload)
            if pkt is not None:
                pkt["t_ms"] = t_ms
                packets.append(pkt)
    return packets


def packets_from_pcap(data: bytes) -> list[dict[str, Any]]:
    """Read and decode a classic pcap file."""
    linktype, frames = read_pcap(data)
    return decode(linktype, frames)


# ---------------------------------------------------------------------- render


def render(pkt: dict[str, Any]) -> str:
    """Render one decoded packet as one line, in the spirit of tcpdump -nn."""
    t = f"{pkt['t_ms']:>9.1f} ms  "
    if pkt["kind"] == "arp":
        if pkt["op"] == "request":
            return f"{t}ARP who-has {pkt['target_ip']} tell {pkt['sender_ip']}"
        return f"{t}ARP {pkt['sender_ip']} is-at {pkt['sender_mac']}"
    src, dst = pkt["src"], pkt["dst"]
    proto = pkt["proto"]
    if proto == "icmp":
        kind = pkt.get("icmp_type")
        if kind in (0, 8):
            name = "echo request" if kind == 8 else "echo reply"
            return f"{t}ICMP {src} > {dst} {name} seq {pkt.get('echo_seq')} ttl {pkt['ttl']}"
        if kind == 3:
            code = pkt.get("icmp_code")
            q = pkt.get("quoted") or {}
            about = f"{q.get('proto', '?').upper()} {q.get('src')}"
            if "sport" in q:
                about += f":{q['sport']} > {q.get('dst')}:{q['dport']}"
            else:
                about += f" > {q.get('dst')}"
            meaning = ICMP_UNREACH_CODES.get(code, "unknown code")
            return f"{t}ICMP {src} > {dst} unreachable type 3 code {code} ({meaning}) for {about}"
        return f"{t}ICMP {src} > {dst} type {kind} code {pkt.get('icmp_code')}"
    if proto == "udp" and "dns" in pkt:
        dns = pkt["dns"]
        head = f"{t}DNS {src}:{pkt['sport']} > {dst}:{pkt['dport']} id {dns['id']} "
        if not dns["response"]:
            return head + f"query {dns.get('qtype')} {dns.get('qname')}"
        answers = ", ".join(f"{a['type']} {a['data']}" for a in dns["answers"]) or "no answers"
        return head + f"response {dns['rcode']} {dns.get('qtype')} {dns.get('qname')} {answers}"
    if proto == "tcp":
        extra = f" win {pkt.get('window')} ttl {pkt['ttl']}"
        if pkt.get("http_status_line"):
            extra += f" {pkt['http_status_line']}"
        elif pkt.get("payload_len"):
            extra += f" len {pkt['payload_len']}"
        return f"{t}TCP {src}:{pkt['sport']} > {dst}:{pkt['dport']} [{pkt['flags']}]{extra}"
    return f"{t}{proto.upper()} {src} > {dst}"


def key_lines(packets: list[dict[str, Any]], client: str | None, port: int | None) -> list[str]:
    """Render the packets a diagnosis rests on: ARP, DNS, the TCP port, and ICMP errors.

    Echo traffic and unrelated ports drop out. A long list keeps the first and last
    twelve lines, so the opening exchange and the final outcome both stay visible.
    """
    keep: list[str] = []
    for p in packets:
        if p["kind"] == "arp":
            if client in (p["sender_ip"], p["target_ip"]):
                keep.append(render(p))
            continue
        if client not in (p.get("src"), p.get("dst")):
            continue
        on_port = p["proto"] == "tcp" and (port is None or port in (p.get("sport"), p.get("dport")))
        if "dns" in p or (p["proto"] == "icmp" and p.get("icmp_type") == 3) or on_port:
            keep.append(render(p))
    if len(keep) > 24:
        skipped = len(keep) - 24
        keep = [*keep[:12], f"[{skipped} packets omitted; the run record keeps all]", *keep[-12:]]
    return keep


# --------------------------------------------------------------------- analysis

VERDICT_MEANING = {
    "nothing_sent": (
        "No DNS query, ARP request, or TCP segment left the client. The client stack failed "
        "before any packet reached the wire, so the fault sits on the client itself, e.g. a "
        "missing route for the destination."
    ),
    "dns_rejected": (
        "The DNS server address answered the query with ICMP port unreachable. A host lives "
        "at the address and runs no DNS service on UDP port 53."
    ),
    "dns_no_response": (
        "The DNS query left the client and no response or ICMP error came back. The server "
        "address received the query, or the query got lost on the path; read the ARP result "
        "and a ping of the server address to separate a silent DNS service from a dead host."
    ),
    "dns_error_rcode": (
        "The DNS server answered with an error response code. The server runs; the zone "
        "data or the server policy rejected the query."
    ),
    "dns_no_address": "The DNS server answered NOERROR without an address record for the name.",
    "arp_unanswered": (
        "The client asked ARP for the destination address on the local link and no host "
        "answered, so no TCP segment ever left the client. No host owns the address on the "
        "subnet; the address itself is wrong or the host is gone. A firewall on a live host "
        "cannot cause the pattern, because ARP runs below IP filtering."
    ),
    "tcp_no_answer": (
        "SYN segments left the client and the destination stayed silent: no SYN-ACK, no RST, "
        "no ICMP error. A filter dropped the segments, or replies took a broken return path."
    ),
    "tcp_icmp_reject": (
        "The connection attempt drew an ICMP destination unreachable message. The type, code, "
        "and reporting address name the device and the reason for the reject; code 13, 10, "
        "or 9 marks a reject by an administrative filter."
    ),
    "tcp_reset": (
        "The destination answered the SYN with a TCP RST. The destination host stack is alive. "
        "A port without a listening socket and a firewall reject with tcp-reset produce the "
        "same RST, so the packets alone cannot separate the two; read the listening sockets "
        "on the server."
    ),
    "tcp_open_no_http": (
        "The TCP handshake completed and no HTTP response arrived. Packets after the "
        "handshake fail on the path, or the server hangs."
    ),
    "http_response": "The TCP handshake completed and the server returned an HTTP response.",
}


@dataclass
class _Query:
    server: str
    sport: int
    ident: int
    qname: str | None
    qtype: str | None
    t_ms: float
    response: dict[str, Any] | None = None
    icmp: dict[str, Any] | None = None


@dataclass
class _Attempt:
    dst: str
    dport: int
    sport: int
    syn_ms: list[float] = field(default_factory=list)
    synack_ms: float | None = None
    rst: dict[str, Any] | None = None
    icmp: dict[str, Any] | None = None
    http_status: int | None = None
    http_status_line: str | None = None


def infer_client(packets: list[dict[str, Any]]) -> str | None:
    """Return the address sending the most SYNs, DNS queries, and ARP requests."""
    votes: Counter[str] = Counter()
    for p in packets:
        if p["kind"] == "arp" and p["op"] == "request":
            votes[p["sender_ip"]] += 1
        elif p["kind"] == "ipv4":
            opens = p["proto"] == "tcp" and p.get("syn") and not p.get("ack_flag")
            asks = "dns" in p and not p["dns"]["response"]
            if opens or asks:
                votes[p["src"]] += 3
    return votes.most_common(1)[0][0] if votes else None


def analyze(
    packets: list[dict[str, Any]],
    client: str | None = None,
    name: str | None = None,
    port: int | None = None,
    lab_resolver: str | None = None,
) -> dict[str, Any]:
    """Classify a capture taken on the client interface.

    Args:
        packets: Output of ``decode``.
        client: Client address. Inferred from the traffic if omitted.
        name: Target hostname, e.g. ``web.tfi.test``. Limits DNS findings to the name.
        port: Target TCP port. Limits TCP findings to the port.
        lab_resolver: Resolver address the lab configures, reported beside each query.

    Returns:
        A report with ARP, DNS, TCP, and ICMP echo findings, a ``verdict`` for the
        first failing stage, and a ``meaning`` sentence for the verdict.
    """
    client = client or infer_client(packets)
    want = (name.rstrip(".") + ".").lower() if name else None
    arp: dict[str, dict[str, Any]] = {}
    queries: dict[tuple[str, int, int], _Query] = {}
    attempts: dict[tuple[int, str, int], _Attempt] = {}
    echo: dict[str, dict[str, int]] = {}
    other_icmp: list[dict[str, Any]] = []

    def arp_entry(ip: str) -> dict[str, Any]:
        return arp.setdefault(ip, {"requests": 0, "replies": 0, "mac": None})

    for p in packets:
        if p["kind"] == "arp":
            if p["op"] == "request" and p["sender_ip"] == client:
                arp_entry(p["target_ip"])["requests"] += 1
            elif p["op"] == "reply" and p["target_ip"] == client:
                entry = arp_entry(p["sender_ip"])
                entry["replies"] += 1
                entry["mac"] = p["sender_mac"]
            continue
        src, dst, proto = p["src"], p["dst"], p["proto"]
        if proto == "udp" and "dns" in p:
            dns = p["dns"]
            if src == client and not dns["response"]:
                if want and (dns.get("qname") or "").lower() != want:
                    continue
                key = (dst, p["sport"], dns["id"])
                queries.setdefault(
                    key,
                    _Query(
                        dst, p["sport"], dns["id"], dns.get("qname"), dns.get("qtype"), p["t_ms"]
                    ),
                )
            elif dst == client and dns["response"]:
                q = queries.get((src, p["dport"], dns["id"]))
                if q and q.response is None:
                    q.response = {**dns, "rtt_ms": round(p["t_ms"] - q.t_ms, 3)}
        elif proto == "tcp":
            if src == client and p.get("syn") and not p.get("ack_flag"):
                if port and p["dport"] != port:
                    continue
                a = attempts.setdefault(
                    (p["sport"], dst, p["dport"]), _Attempt(dst, p["dport"], p["sport"])
                )
                a.syn_ms.append(p["t_ms"])
            elif dst == client:
                a = attempts.get((p["dport"], src, p["sport"]))
                if a is None or not a.syn_ms:
                    continue
                if p.get("syn") and p.get("ack_flag") and a.synack_ms is None:
                    a.synack_ms = round(p["t_ms"] - a.syn_ms[0], 3)
                elif p.get("rst") and a.synack_ms is None and a.rst is None:
                    a.rst = {
                        "rtt_ms": round(p["t_ms"] - a.syn_ms[0], 3),
                        "ttl": p["ttl"],
                        "ip_id": p["ip_id"],
                        "window": p.get("window"),
                        "from": src,
                    }
                if p.get("http_status") and a.http_status is None:
                    a.http_status = p["http_status"]
                    a.http_status_line = p.get("http_status_line")
        elif proto == "icmp":
            kind = p.get("icmp_type")
            if kind in (0, 8):
                peer = dst if kind == 8 else src
                e = echo.setdefault(peer, {"requests": 0, "replies": 0})
                if kind == 8 and src == client:
                    e["requests"] += 1
                elif kind == 0 and dst == client:
                    e["replies"] += 1
                continue
            if kind != 3 or dst != client:
                continue
            q = p.get("quoted") or {}
            err = {
                "type": 3,
                "code": p.get("icmp_code"),
                "meaning": ICMP_UNREACH_CODES.get(p.get("icmp_code"), "unknown code"),
                "from": src,
                "ttl": p["ttl"],
                "t_ms": p["t_ms"],
            }
            if q.get("proto") == "udp" and q.get("dport") == 53:
                for query in queries.values():
                    if (
                        query.server == q.get("dst")
                        and query.sport == q.get("sport")
                        and query.icmp is None
                    ):
                        query.icmp = {**err, "rtt_ms": round(p["t_ms"] - query.t_ms, 3)}
                continue
            if q.get("proto") == "tcp":
                a = attempts.get((q.get("sport"), q.get("dst"), q.get("dport")))
                if a is not None and a.icmp is None:
                    a.icmp = {
                        **err,
                        "rtt_ms": round(p["t_ms"] - a.syn_ms[0], 3) if a.syn_ms else None,
                    }
                    continue
            other_icmp.append({**err, "about": q})

    dns_view = [_query_view(q, lab_resolver) for q in queries.values()]
    answers = sorted(
        {
            a["data"]
            for q in queries.values()
            if q.response
            for a in q.response["answers"]
            if a["type"] == "A"
        }
    )
    tcp_view = [_attempt_view(a) for a in attempts.values()]
    targets = answers or sorted({a.dst for a in attempts.values()})
    arp_view = {ip: _arp_view(arp.get(ip), ip, attempts) for ip in targets}
    for server in sorted({q.server for q in queries.values()}):
        arp_view.setdefault(server, _arp_view(arp.get(server), server, {}))

    verdict = _verdict(dns_view, answers, arp_view, tcp_view, packets, client, bool(want))
    return {
        "client": client,
        "packets": len(packets),
        "packets_from_client": sum(
            1
            for p in packets
            if (p["kind"] == "arp" and p["sender_ip"] == client) or p.get("src") == client
        ),
        "dns": dns_view,
        "addresses": answers,
        "arp": arp_view,
        "tcp": tcp_view,
        "icmp_echo": echo,
        "other_icmp_errors": other_icmp,
        "verdict": verdict,
        "meaning": VERDICT_MEANING.get(verdict, ""),
    }


def _query_view(q: _Query, lab_resolver: str | None) -> dict[str, Any]:
    view: dict[str, Any] = {"server": q.server, "name": q.qname, "type": q.qtype}
    if lab_resolver:
        view["server_is_lab_resolver"] = q.server == lab_resolver
    if q.response:
        view["outcome"] = "answered"
        view["rcode"] = q.response["rcode"]
        view["answers"] = [a["data"] for a in q.response["answers"]]
        view["rtt_ms"] = q.response["rtt_ms"]
    elif q.icmp:
        view["outcome"] = "icmp_error"
        view["icmp"] = {k: q.icmp[k] for k in ("type", "code", "meaning", "from", "rtt_ms")}
    else:
        view["outcome"] = "no_response"
    return view


def _arp_view(entry: dict[str, Any] | None, ip: str, attempts: dict) -> dict[str, Any]:
    if entry and entry["replies"]:
        return {"state": "resolved", "requests": entry["requests"], "mac": entry["mac"]}
    if entry and entry["requests"]:
        return {"state": "unanswered", "requests": entry["requests"]}
    sent = any(a.dst == ip and a.syn_ms for a in (attempts.values() if attempts else []))
    # A segment sent without an ARP exchange in the capture used a cached entry.
    return {"state": "cached" if sent else "not_seen", "requests": 0}


def _attempt_view(a: _Attempt) -> dict[str, Any]:
    view: dict[str, Any] = {"dst": f"{a.dst}:{a.dport}", "syn_sent": len(a.syn_ms)}
    if a.synack_ms is not None:
        view["response"] = "syn_ack"
        view["rtt_ms"] = a.synack_ms
        if a.http_status is not None:
            view["http_status"] = a.http_status
    elif a.rst:
        view["response"] = "rst"
        view["rtt_ms"] = a.rst["rtt_ms"]
        view["rst"] = {k: a.rst[k] for k in ("from", "ttl", "ip_id", "window")}
    elif a.icmp:
        view["response"] = "icmp_unreachable"
        view["icmp"] = {k: a.icmp[k] for k in ("type", "code", "meaning", "from", "rtt_ms")}
    else:
        view["response"] = "none"
        if len(a.syn_ms) > 1:
            view["retransmit_span_ms"] = round(a.syn_ms[-1] - a.syn_ms[0], 1)
    return view


def _verdict(dns, answers, arp, tcp, packets, client, named) -> str:
    """Name the first failing stage: DNS, then ARP, then TCP, then HTTP."""
    if not any(
        (p["kind"] == "arp" and p["sender_ip"] == client and p["op"] == "request")
        or p.get("src") == client
        for p in packets
    ):
        return "nothing_sent"
    if named:
        if not dns:
            if not tcp:
                return "nothing_sent"
        else:
            outcomes = {d["outcome"] for d in dns}
            if "answered" not in outcomes:
                return "dns_rejected" if "icmp_error" in outcomes else "dns_no_response"
            answered = [d for d in dns if d["outcome"] == "answered"]
            if all(d["rcode"] != "NOERROR" for d in answered):
                return "dns_error_rcode"
            if not answers:
                return "dns_no_address"
    if not tcp:
        if any(arp.get(ip, {}).get("state") == "unanswered" for ip in answers):
            return "arp_unanswered"
        return "nothing_sent"
    responses = [t["response"] for t in tcp]
    if "syn_ack" in responses:
        if any(t.get("http_status") for t in tcp):
            return "http_response"
        return "tcp_open_no_http"
    if "rst" in responses:
        return "tcp_reset"
    if "icmp_unreachable" in responses:
        return "tcp_icmp_reject"
    return "tcp_no_answer"


def summary_line(report: dict[str, Any]) -> str:
    """Write one line for the console and the model: the verdict and the deciding packets."""
    parts: list[str] = []
    seen: set[tuple] = set()
    for d in report["dns"]:
        if d["outcome"] == "answered":
            key = (d["server"], d["name"], d["type"], tuple(d.get("answers") or []))
        else:
            key = (d["server"], d["name"], d["outcome"])
        if key in seen:
            continue
        seen.add(key)
        server = d["server"]
        if d.get("server_is_lab_resolver") is False:
            server += " (not the lab resolver)"
        if d["outcome"] == "answered":
            data = ", ".join(d.get("answers") or []) or "no records"
            parts.append(f"DNS {d['type']} {d['name']} to {server}: {d['rcode']} {data}")
        elif d["outcome"] == "icmp_error":
            icmp = d["icmp"]
            parts.append(
                f"DNS to {server}: ICMP type 3 code {icmp['code']} "
                f"({icmp['meaning']}) from {icmp['from']}"
            )
        else:
            parts.append(f"DNS to {server}: no response")
    for ip, state in report["arp"].items():
        if state["state"] == "unanswered":
            parts.append(f"ARP for {ip}: {state['requests']} requests, no reply")
        elif state["state"] == "resolved":
            parts.append(f"ARP for {ip}: resolved")
        elif state["state"] == "cached":
            parts.append(f"ARP for {ip}: cached entry, no ARP needed")
    for t in report["tcp"][:2]:
        r = t["response"]
        if r == "syn_ack":
            extra = f", HTTP {t['http_status']}" if t.get("http_status") else ""
            parts.append(f"TCP {t['dst']}: SYN-ACK in {t['rtt_ms']:.1f} ms{extra}")
        elif r == "rst":
            parts.append(f"TCP {t['dst']}: RST in {t['rtt_ms']:.1f} ms, ttl {t['rst']['ttl']}")
        elif r == "icmp_unreachable":
            i = t["icmp"]
            parts.append(
                f"TCP {t['dst']}: ICMP type 3 code {i['code']} ({i['meaning']}) from {i['from']}"
            )
        else:
            parts.append(f"TCP {t['dst']}: {t['syn_sent']} SYN sent, no answer")
    detail = "; ".join(parts) if parts else "no client packets on the wire"
    return f"verdict {report['verdict']}: {detail}"


# ------------------------------------------------------------- live capture


@dataclass
class Capture:
    """Bytes and metadata of one live capture."""

    pcap: bytes
    interface: str
    started: bool
    stderr: str
    argv: list[str]
    error: str | None = None


class LiveCapture:
    """tcpdump inside the client network namespace, run from the injector image.

    The client image stays unchanged: ``docker run --network container:<client>``
    starts tcpdump in the namespace of the client, so the capture sees exactly the
    packets the client sends and receives.
    """

    def __init__(self, container: str, image: str, interface: str, snaplen: int = 512) -> None:
        self.name = f"tfi-wire-{uuid.uuid4().hex[:8]}"
        self.argv = [
            "docker", "run", "--rm", "--init", "--name", self.name,
            "--network", f"container:{container}", "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
            image, "tcpdump", "-i", interface, "-nn", "-U", "-s", str(snaplen), "-w", "-",
        ]  # fmt: skip
        self.interface = interface
        self._out = bytearray()
        self._err: list[str] = []
        self._ready = threading.Event()
        self._proc: subprocess.Popen[bytes] | None = None
        self._threads: list[threading.Thread] = []

    def _read_out(self) -> None:
        assert self._proc and self._proc.stdout
        for chunk in iter(lambda: self._proc.stdout.read(4096), b""):
            self._out.extend(chunk)

    def _read_err(self) -> None:
        assert self._proc and self._proc.stderr
        for raw in iter(self._proc.stderr.readline, b""):
            line = raw.decode("utf-8", "replace").rstrip()
            self._err.append(line)
            if "listening on" in line:
                self._ready.set()

    def start(self, timeout: float = 15.0) -> bool:
        """Start tcpdump and wait for the listening line. Returns True once capturing."""
        try:
            self._proc = subprocess.Popen(self.argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except FileNotFoundError:
            self._err.append("docker CLI not found on PATH")
            return False
        self._threads = [
            threading.Thread(target=self._read_out, daemon=True),
            threading.Thread(target=self._read_err, daemon=True),
        ]
        for thread in self._threads:
            thread.start()
        started = self._ready.wait(timeout)
        if started:
            time.sleep(0.3)  # libpcap reports listening just before the socket fills
        return started

    def stop(self, linger: float = 0.8) -> Capture:
        """Wait for late packets, stop tcpdump, and return the capture."""
        time.sleep(linger)
        subprocess.run(
            ["docker", "stop", "-t", "2", self.name], capture_output=True, check=False, timeout=20
        )
        if self._proc is not None:
            try:
                self._proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        for thread in self._threads:
            thread.join(timeout=5)
        return Capture(
            pcap=bytes(self._out),
            interface=self.interface,
            started=self._ready.is_set(),
            stderr="\n".join(self._err),
            argv=self.argv,
        )
