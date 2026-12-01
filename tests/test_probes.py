import subprocess

import pytest
from conftest import FakeExecutor, fixture

from tfi import probes
from tfi.probes import LabError, ProbeError, ProbeRunner, check_host, check_url


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("web.tfi.test", "web.tfi.test"),
        ("WEB.TFI.TEST.", "web.tfi.test"),
        ("10.77.2.80", "10.77.2.80"),
        ("tfi.test", "tfi.test"),
    ],
)
def test_lab_targets_pass(value, expected):
    assert check_host(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "google.com",
        "8.8.8.8",
        "192.168.1.1",
        "10.78.0.1",
        "web.tfi.test.evil.com",
        "tfi.test.com",
        "-f",
        "",
        "::1",
        "web tfi.test",
        "web.tfi.test;id",
        None,
        42,
    ],
)
def test_targets_outside_the_lab_fail(value):
    with pytest.raises(ProbeError):
        check_host(value)


def test_url_normalization_and_rejection():
    assert check_url("http://WEB.tfi.test:8080/x?q=1#frag") == "http://web.tfi.test:8080/x?q=1"
    assert check_url("https://10.77.2.80") == "https://10.77.2.80/"
    for bad in [
        "ftp://web.tfi.test/",
        "http://user:pw@web.tfi.test/",
        "http://example.com/",
        "http://web.tfi.test/ x",
        "http://web.tfi.test:99999/",
        "web.tfi.test",
    ]:
        with pytest.raises(ProbeError):
            check_url(bad)


def test_runner_uses_argument_lists_and_numbers_probes(executor):
    runner = ProbeRunner("client", executor=executor)
    first = runner.run("dig", {"name": "web.tfi.test"})
    second = runner.run("curl", {"url": "http://web.tfi.test/"})
    assert (first.id, second.id) == ("P01", "P02")
    container, argv = executor.calls[0]
    assert container == "tfi-client"
    assert argv == ["dig", "+time=2", "+tries=1", "web.tfi.test", "A"]
    assert not {"sh", "bash", "-c"} & set(argv)
    assert first.command == "docker exec tfi-client dig +time=2 +tries=1 web.tfi.test A"
    assert "'%{json}'" in second.command and "'*'" in second.command
    assert first.parsed["addresses"] == ["10.77.2.80"]


def test_rejected_probe_consumes_no_id(executor):
    runner = ProbeRunner("client", executor=executor)
    with pytest.raises(ProbeError):
        runner.run("curl", {"url": "http://example.com/"})
    assert runner.run("ping", {"host": "web.tfi.test"}).id == "P01"
    assert executor.calls[0][1][0] == "ping"


def test_argument_rules(executor):
    runner = ProbeRunner("client", executor=executor)
    with pytest.raises(ProbeError):
        runner.run("dig", {"name": "10.77.2.80"})
    with pytest.raises(ProbeError):
        runner.run("dig", {"name": "web.tfi.test", "server": "resolver.tfi.test"})
    with pytest.raises(ProbeError):
        runner.run("dig", {"name": "web.tfi.test", "record_type": "AXFR"})
    with pytest.raises(ProbeError):
        runner.run("nmap", {"host": "web.tfi.test"})
    ping = runner.run("ping", {"host": "web.tfi.test", "count": 50})
    assert ping.args["count"] == 5
    dig = runner.run("dig", {"name": "web.tfi.test", "server": "10.77.2.53", "record_type": "aaaa"})
    assert dig.argv == ["dig", "+time=2", "+tries=1", "@10.77.2.53", "web.tfi.test", "AAAA"]


def test_unknown_vantage():
    with pytest.raises(ProbeError):
        ProbeRunner("web")


def test_model_view_is_compact(executor):
    result = ProbeRunner("client", executor=executor).run("curl", {"url": "http://web.tfi.test/"})
    view = result.for_model(1, 12)
    assert view["probe_id"] == "P01"
    assert view["probes_left"] == 11
    assert "curl_version" not in view["result"]
    assert view["result"]["outcome"] == "connected"


def test_docker_failures_raise_lab_error(monkeypatch):
    def fake_run(*args, **kwargs):
        return subprocess.CompletedProcess(
            args[0], 1, "", "Error response from daemon: No such container: tfi-client\n"
        )

    monkeypatch.setattr(probes.subprocess, "run", fake_run)
    with pytest.raises(LabError, match="docker compose"):
        probes.docker_exec("tfi-client", ["dig", "web.tfi.test"], 5)


@pytest.mark.parametrize(
    ("code", "stderr"),
    [
        (
            1,
            "failed to connect to the docker API at unix:///var/run/docker.sock; check if the "
            "path is correct and if the daemon is running",
        ),
        (1, "Cannot connect to the Docker daemon at unix:///var/run/docker.sock."),
        (126, "OCI runtime exec failed: exec failed: permission denied"),
        (127, 'OCI runtime exec failed: exec: "dig": executable file not found in $PATH'),
    ],
)
def test_daemon_and_exec_failures_raise_lab_error(monkeypatch, code, stderr):
    def fake_run(*args, **kwargs):
        return subprocess.CompletedProcess(args[0], code, "", stderr)

    monkeypatch.setattr(probes.subprocess, "run", fake_run)
    with pytest.raises(LabError):
        probes.docker_exec("tfi-client", ["dig", "web.tfi.test"], 5)


def test_probe_failure_is_a_result_not_an_error():
    outputs = {"ping": (1, fixture("ping_no_reply.txt"), "")}
    result = ProbeRunner("client", executor=FakeExecutor(outputs)).run(
        "ping", {"host": "10.77.2.80"}
    )
    assert result.exit_code == 1
    assert result.parsed["outcome"] == "no_reply"


# ----------------------------------------------------------------- host state

NETSTAT_LOOPBACK = """Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State
tcp        0      0 127.0.0.1:80            0.0.0.0:*               LISTEN
tcp        0      0 127.0.0.11:38121        0.0.0.0:*               LISTEN
"""
NETSTAT_ROUTES = """Kernel IP routing table
Destination     Gateway         Genmask         Flags   MSS Window  irtt Iface
10.77.2.0       0.0.0.0         255.255.255.0   U         0 0          0 eth0
"""


def test_host_state_reads_web_sockets_from_the_web_container():
    executor = FakeExecutor({"netstat": (0, NETSTAT_LOOPBACK, "")})
    runner = ProbeRunner("client", executor=executor)
    result = runner.run("host_state", {"host": "web", "view": "sockets"})
    assert executor.calls[0] == ("tfi-web", ["netstat", "-ltn"])
    assert result.vantage == "web" and result.container == "tfi-web"
    assert result.parsed["port_state"] == "loopback_only"
    assert result.parsed["other_service_listeners"] == []
    assert result.parsed["docker_dns_listeners"] == ["127.0.0.11:38121"]
    assert "loopback address only" in result.summary
    assert "other service listeners: none" in result.summary


def test_host_state_stopped_service_keeps_docker_dns_out_of_the_service_list():
    stopped = NETSTAT_LOOPBACK.replace("127.0.0.1:80  ", "").splitlines()
    text = "\n".join(line for line in stopped if ":80 " not in line) + "\n"
    executor = FakeExecutor({"netstat": (0, text, "")})
    result = ProbeRunner("client", executor=executor).run(
        "host_state", {"host": "web", "view": "sockets"}
    )
    assert result.parsed["port_state"] == "none"
    assert result.parsed["other_service_listeners"] == []
    assert result.summary.startswith("web sockets: no socket listens on port 80")


def test_host_state_routes_report_the_route_back_to_the_client():
    executor = FakeExecutor({"netstat": (0, NETSTAT_ROUTES, "")})
    result = ProbeRunner("client", executor=executor).run(
        "host_state", {"host": "web", "view": "routes"}
    )
    assert executor.calls[0] == ("tfi-web", ["netstat", "-rn"])
    assert result.parsed["route_to"]["client"] == {"address": "10.77.2.10", "route": "10.77.2.0/24"}


def test_host_state_flushed_client_table_shows_missing_routes():
    executor = FakeExecutor({"ip": (0, "", "")})
    result = ProbeRunner("client", executor=executor).run(
        "host_state", {"host": "client", "view": "routes"}
    )
    assert result.parsed["route_to"]["web"]["route"] is None
    assert "route to web 10.77.2.80: missing" in result.summary


@pytest.mark.parametrize(
    "args",
    [{"host": "resolver", "view": "sockets"}, {"host": "web", "view": "iptables"}, {}],
)
def test_host_state_rejects_hosts_and_views_outside_the_list(args):
    with pytest.raises(ProbeError):
        ProbeRunner("client", executor=lambda *a: None).run("host_state", args)
