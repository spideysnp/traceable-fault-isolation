"""Wire probe tests on real lab captures with known ground truth."""

import base64
import struct
from pathlib import Path

import pytest
from conftest import FIXTURES, FakeExecutor, curl_capture, fixture

from tfi import config, wire
from tfi.probes import ProbeRunner

PCAPS = FIXTURES / "pcap"

# Milestone 2 capture -> (injected fault, wire verdict the packets support)
EXPECTED = {
    "m2-s01-no-fault": ("NO_FAULT", "http_response"),
    "m2-s02-svc-down": ("SVC_DOWN", "tcp_reset"),
    "m2-s03-dns-stale-record": ("DNS_STALE_RECORD", "arp_unanswered"),
    "m2-s04-dns-resolver-down": ("DNS_RESOLVER_DOWN", "dns_no_response"),
    "m2-s05-l3-client-no-route": ("L3_CLIENT_NO_ROUTE", "nothing_sent"),
    "m2-s06-fw-drop-all": ("FW_DROP_ALL", "tcp_no_answer"),
    "m2-s07-unseen-icmp-admin-prohibited": ("UNSEEN ICMP 3/13", "tcp_icmp_reject"),
    "m2-s09-dns-wrong-resolver": ("DNS_WRONG_RESOLVER", "dns_rejected"),
    "m2-s10-unseen-firewall-rst": ("UNSEEN forged RST", "tcp_reset"),
}


def analyze(stem: str) -> dict:
    packets = wire.packets_from_pcap((PCAPS / f"{stem}.pcap").read_bytes())
    return wire.analyze(
        packets, client="10.77.2.10", name="web.tfi.test", port=80, lab_resolver="10.77.2.53"
    )


@pytest.mark.parametrize("stem", EXPECTED, ids=EXPECTED)
def test_verdict_matches_the_injected_fault(stem):
    assert analyze(stem)["verdict"] == EXPECTED[stem][1]


def test_stale_record_shows_unanswered_arp_and_no_syn():
    report = analyze("m2-s03-dns-stale-record")
    assert report["addresses"] == ["10.77.2.99"]
    assert report["arp"]["10.77.2.99"]["state"] == "unanswered"
    assert report["arp"]["10.77.2.99"]["requests"] >= 3
    assert report["tcp"] == []


def test_admin_prohibited_reject_carries_type_3_code_13():
    report = analyze("m2-s07-unseen-icmp-admin-prohibited")
    icmp = report["tcp"][0]["icmp"]
    assert (icmp["type"], icmp["code"], icmp["from"]) == (3, 13, "10.77.2.80")
    assert icmp["meaning"] == "communication administratively prohibited"


def test_wrong_resolver_query_draws_port_unreachable_from_the_web_host():
    report = analyze("m2-s09-dns-wrong-resolver")
    query = report["dns"][0]
    assert query["server"] == "10.77.2.80" and query["server_is_lab_resolver"] is False
    assert query["outcome"] == "icmp_error" and query["icmp"]["code"] == 3


def test_paused_resolver_stays_silent_while_arp_resolves():
    report = analyze("m2-s04-dns-resolver-down")
    assert {q["outcome"] for q in report["dns"]} == {"no_response"}
    assert report["arp"]["10.77.2.53"]["state"] == "resolved"


def test_drop_all_retransmits_the_syn():
    report = analyze("m2-s06-fw-drop-all")
    attempt = report["tcp"][0]
    assert attempt["response"] == "none" and attempt["syn_sent"] >= 2
    assert report["arp"]["10.77.2.80"]["state"] == "resolved"


def test_kernel_reset_and_iptables_reset_share_every_header_field():
    # The finding behind the Skill rule: the RST alone cannot separate SVC_DOWN from a
    # firewall reject with tcp-reset; only the socket table on web can.
    kernel = analyze("m2-s02-svc-down")["tcp"][0]["rst"]
    forged = analyze("m2-s10-unseen-firewall-rst")["tcp"][0]["rst"]
    assert kernel == forged == {"from": "10.77.2.80", "ttl": 64, "ip_id": 0, "window": 0}


def test_normal_capture_shows_http_200():
    report = analyze("m2-s01-no-fault")
    assert any(t.get("http_status") == 200 for t in report["tcp"])


def test_render_writes_one_line_per_packet():
    packets = wire.packets_from_pcap(
        (PCAPS / "m2-s07-unseen-icmp-admin-prohibited.pcap").read_bytes()
    )
    lines = [wire.render(p) for p in packets]
    assert any("type 3 code 13" in line for line in lines)
    assert any("ARP who-has 10.77.2.80 tell 10.77.2.10" in line for line in lines)


def test_reader_rejects_pcapng_and_short_files():
    with pytest.raises(wire.WireError):
        wire.read_pcap(b"\x0a\x0d\x0d\x0a" + b"\0" * 40)
    with pytest.raises(wire.WireError):
        wire.read_pcap(b"\xd4\xc3\xb2\xa1")


def test_reader_drops_a_partial_last_record():
    data = (PCAPS / "m2-s02-svc-down.pcap").read_bytes()
    _, whole = wire.read_pcap(data)
    _, cut = wire.read_pcap(data[:-10])
    assert len(cut) == len(whole) - 1


def test_reader_accepts_linux_cooked_captures():
    # SLL2 header (20 bytes) with protocol 0x0806 followed by one ARP request.
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, wire.LINK_LINUX_SLL2)
    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + b"\x02" * 6 + bytes([10, 77, 2, 10])
    arp += b"\0" * 6 + bytes([10, 77, 2, 99])
    frame = struct.pack("!HH", 0x0806, 0) + b"\0" * 16 + arp
    record = struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame
    packets = wire.packets_from_pcap(header + record)
    assert packets[0]["kind"] == "arp" and packets[0]["target_ip"] == "10.77.2.99"


class FakeCapture:
    """Stands in for LiveCapture with a saved pcap."""

    def __init__(self, pcap: bytes, started: bool = True) -> None:
        self.pcap = pcap
        self.started = started

    def __call__(self, container: str, image: str, interface: str) -> "FakeCapture":
        self.args = (container, image, interface)
        return self

    def start(self) -> bool:
        return self.started

    def stop(self) -> wire.Capture:
        return wire.Capture(
            pcap=self.pcap,
            interface=self.args[2],
            started=self.started,
            stderr="tcpdump: listening on eth0",
            argv=["docker", "run", "tcpdump"],
        )


IP_ADDR = "2: eth0    inet 10.77.2.10/24 brd 10.77.2.255 scope global eth0\n"


def wire_runner(pcap_stem: str, curl_name: str, curl_exit: int, started: bool = True):
    stdout, stderr = curl_capture(curl_name)
    executor = FakeExecutor(
        {"ip": (0, IP_ADDR, ""), "curl": (curl_exit, stdout, stderr), "dig": (0, "", "")}
    )
    capture = FakeCapture((PCAPS / f"{pcap_stem}.pcap").read_bytes(), started)
    return ProbeRunner("client", executor=executor, capture_factory=capture), capture, executor


def test_wire_probe_runs_curl_inside_the_capture_and_classifies():
    runner, capture, executor = wire_runner("m2-s07-unseen-icmp-admin-prohibited", "curl_ok", 0)
    result = runner.run("wire", {"url": "http://web.tfi.test/"})
    assert result.id == "P01" and result.tool == "wire"
    assert capture.args == ("tfi-client", config.INJECTOR_IMAGE, "eth0")
    assert executor.calls[0][1][:3] == ["ip", "-o", "-4"]
    assert executor.calls[1][1][0] == "curl"
    assert result.parsed["verdict"] == "tcp_icmp_reject"
    assert result.summary.startswith("verdict tcp_icmp_reject")
    assert base64.b64decode(result.attachments["pcap_b64"]) == capture.pcap
    view = result.for_model(1, 12)
    assert "type 3 code 13" in view["output"]
    assert view["result"]["meaning"].startswith("The connection attempt drew an ICMP")


def test_wire_probe_reports_a_capture_that_did_not_start():
    runner, _, _ = wire_runner("m2-s01-no-fault", "curl_ok", 0, started=False)
    result = runner.run("wire", {"url": "http://web.tfi.test/"})
    assert result.parsed["verdict"] == "capture_failed"
    assert result.parsed["curl"]["outcome"] == "connected"


def test_wire_probe_keeps_the_lab_boundary():
    runner, _, _ = wire_runner("m2-s01-no-fault", "curl_ok", 0)
    from tfi.probes import ProbeError

    with pytest.raises(ProbeError):
        runner.run("wire", {"url": "http://example.com/"})
    assert runner.ids == []


def test_live_capture_runs_tcpdump_in_the_client_namespace():
    live = wire.LiveCapture("tfi-client", config.INJECTOR_IMAGE, "eth0")
    argv = live.argv
    assert argv[:3] == ["docker", "run", "--rm"]
    assert "container:tfi-client" in argv
    assert argv[argv.index(config.INJECTOR_IMAGE) + 1 :] == [
        "tcpdump", "-i", "eth0", "-nn", "-U", "-s", "512", "-w", "-",
    ]  # fmt: skip


def test_fixture_folder_holds_every_expected_capture():
    assert {p.stem for p in Path(PCAPS).glob("*.pcap")} == set(EXPECTED)
    assert fixture("README.md")
