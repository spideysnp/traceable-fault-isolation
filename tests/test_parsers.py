from conftest import curl_capture, fixture

from tfi.parsers import parse_curl, parse_dig, parse_ping, summarize


def test_dig_noerror():
    parsed = parse_dig(fixture("dig_noerror.txt"), "", 0)
    assert parsed["outcome"] == "answer"
    assert parsed["status"] == "NOERROR"
    assert parsed["addresses"] == ["10.77.2.80"]
    assert parsed["answers"][0] == {
        "name": "web.tfi.test.",
        "ttl": 0,
        "class": "IN",
        "type": "A",
        "data": "10.77.2.80",
    }
    assert parsed["server"] == "10.77.2.53"
    assert parsed["server_port"] == 53
    assert parsed["transport"] == "UDP"
    assert "aa" in parsed["flags"]
    assert parsed["question"] == {"name": "web.tfi.test.", "type": "A"}


def test_dig_nxdomain():
    parsed = parse_dig(fixture("dig_nxdomain.txt"), "", 0)
    assert parsed["outcome"] == "answer"
    assert parsed["status"] == "NXDOMAIN"
    assert parsed["answers"] == []


def test_dig_timeout_names_the_server():
    parsed = parse_dig(fixture("dig_timeout.txt"), "", 9)
    assert parsed["outcome"] == "no_response"
    assert parsed["server"] == "10.77.2.53"
    assert parsed["error"] == "timed out"


def test_dig_refused():
    parsed = parse_dig(fixture("dig_refused.txt"), "", 9)
    assert parsed["outcome"] == "no_response"
    assert parsed["error"] == "connection refused"


def test_dig_legacy_timeout_format():
    parsed = parse_dig(fixture("dig_timeout_legacy.txt"), "", 9)
    assert parsed["outcome"] == "no_response"
    assert parsed["error"] == "timed out"


def test_dig_setup_failure_reads_as_no_response():
    parsed = parse_dig(fixture("dig_network_unreachable.txt"), "", 9)
    assert parsed["outcome"] == "no_response"
    assert parsed["server"] == "10.77.1.53"
    assert parsed["error"] == "network unreachable"


def test_ping_ok():
    parsed = parse_ping(fixture("ping_ok.txt"), "", 0)
    assert parsed["outcome"] == "reply"
    assert (parsed["transmitted"], parsed["received"], parsed["loss_pct"]) == (3, 3, 0.0)
    assert parsed["target_ip"] == "10.77.2.80"
    assert parsed["ttl"] == 64
    assert parsed["rtt_ms"]["avg"] == 0.096


def test_ping_host_unreachable():
    parsed = parse_ping(fixture("ping_host_unreachable.txt"), "", 1)
    assert parsed["outcome"] == "icmp_error"
    assert parsed["errors"] == 3
    assert parsed["icmp_errors"] == [
        {"from": "10.77.2.10", "type": "Destination Host Unreachable", "count": 3}
    ]


def test_ping_no_reply():
    parsed = parse_ping(fixture("ping_no_reply.txt"), "", 1)
    assert parsed["outcome"] == "no_reply"
    assert parsed["loss_pct"] == 100.0


def test_ping_resolve_error():
    parsed = parse_ping("", "ping: web.tfi.test: Temporary failure in name resolution\n", 2)
    assert parsed["outcome"] == "resolve_error"


def test_ping_network_unreachable():
    parsed = parse_ping("", "ping: connect: Network is unreachable\n", 2)
    assert parsed["outcome"] == "local_error"
    assert "Network is unreachable" in parsed["error"]


def test_curl_connected():
    parsed = parse_curl(*curl_capture("curl_ok"), 0)
    assert parsed["outcome"] == "connected"
    assert parsed["http_code"] == 200
    assert parsed["timings"]["tcp_connect_ms"] > 0


def test_curl_refused_reads_reason_and_address_from_verbose_output():
    parsed = parse_curl(*curl_capture("curl_refused"), 7)
    assert parsed["outcome"] == "refused"
    assert parsed["connect_error"] == "Connection refused"
    assert (parsed["remote_ip"], parsed["remote_port"]) == ("127.0.0.1", 1)


def test_curl_connect_timeout():
    parsed = parse_curl(*curl_capture("curl_connect_timeout"), 28)
    assert parsed["outcome"] == "connect_timeout"
    assert parsed["timings"]["tcp_connect_ms"] == 0


def test_curl_transfer_timeout_after_connect():
    parsed = parse_curl(*curl_capture("curl_transfer_timeout"), 28)
    assert parsed["outcome"] == "transfer_timeout"
    assert parsed["timings"]["tcp_connect_ms"] > 0


def test_curl_dns_failure():
    parsed = parse_curl(*curl_capture("curl_dns"), 6)
    assert parsed["outcome"] == "dns_failure"


def test_curl_without_json_keeps_the_error():
    parsed = parse_curl("", "curl: (2) Failed initialization\n", 2)
    assert parsed["outcome"] == "error"
    assert "Failed initialization" in parsed["error"]


def test_summaries_name_the_key_facts():
    dig = parse_dig(fixture("dig_noerror.txt"), "", 0)
    assert summarize("dig", {"name": "web.tfi.test", "record_type": "A"}, dig) == (
        "NOERROR from 10.77.2.53: web.tfi.test A 10.77.2.80"
    )
    ping = parse_ping(fixture("ping_host_unreachable.txt"), "", 1)
    assert "Destination Host Unreachable reported by 10.77.2.10" in summarize("ping", {}, ping)
    refused = parse_curl(*curl_capture("curl_refused"), 7)
    assert summarize("curl", {}, refused).startswith("TCP connection to 127.0.0.1:1 refused")
