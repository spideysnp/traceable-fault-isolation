"""End to end CLI flows with a fake Ollama client and a fake Docker executor."""

import json
from types import SimpleNamespace

import ollama
import pytest
from conftest import FakeClient, FakeExecutor, call, reply
from typer.testing import CliRunner

import tfi.agent as agent_mod
import tfi.lab as lab_mod
import tfi.probes as probes_mod
from tfi.cli import app

runner = CliRunner()
DIGEST = "sha256:" + "a" * 64


def fake_ollama(script):
    """Return a stand in for ``ollama.Client`` answering from a script."""
    chat = FakeClient(script)

    class FakeOllama:
        def __init__(self, host=None, **kwargs):
            self.host = host

        def chat(self, **kwargs):
            return chat.chat(**kwargs)

        def list(self):
            return SimpleNamespace(models=[SimpleNamespace(model="qwen3:8b", digest=DIGEST)])

        def show(self, model):
            return SimpleNamespace(capabilities=["completion", "tools", "thinking"])

        def ps(self):
            loaded = SimpleNamespace(
                model="qwen3:8b",
                digest=DIGEST,
                size=6_000_000_000,
                size_vram=6_000_000_000,
                context_length=16384,
                expires_at=None,
            )
            return SimpleNamespace(models=[loaded])

    return FakeOllama


@pytest.fixture
def lab(monkeypatch):
    """Patch Docker and the Ollama version check so the CLI runs without either."""
    executor = FakeExecutor()
    states = {"tfi-client": "running", "tfi-resolver": "running", "tfi-web": "running"}
    monkeypatch.setattr(probes_mod, "docker_exec", executor)
    monkeypatch.setattr(lab_mod, "docker_server_version", lambda: "29.0.0")
    monkeypatch.setattr(lab_mod, "container_states", lambda *a, **k: states)
    monkeypatch.setattr(lab_mod, "network_internal", lambda *a, **k: True)
    monkeypatch.setattr(lab_mod, "client_nameservers", lambda *a, **k: ["10.77.2.53"])
    monkeypatch.setattr(lab_mod, "image_present", lambda *a, **k: True)
    monkeypatch.setattr(agent_mod, "ollama_version", lambda base: "0.19.2")
    return executor


def test_agent_command_writes_record_and_exports(lab, monkeypatch, tmp_path):
    script = [
        reply(call("dig", name="web.tfi.test")),
        reply(call("ping", host="10.77.2.80")),
        reply(call("curl", url="http://web.tfi.test/")),
        reply(
            call(
                "submit_diagnosis",
                label="NO_FAULT",
                confidence=0.95,
                evidence=["P01", "P02", "P03"],
                rationale="P01 resolves the name, P02 reaches the host, P03 returns HTTP 200.",
            )
        ),
    ]
    monkeypatch.setattr(ollama, "Client", fake_ollama(script))
    args = ["agent", "--label", "normal", "--truth", "no_fault", "--out", str(tmp_path)]
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output

    records = list(tmp_path.glob("*-normal.json"))
    assert len(records) == 1
    record = json.loads(records[0].read_text())
    assert record["outcome"] == "submitted"
    assert record["truth"] == "NO_FAULT" and record["matches_truth"] is True
    assert record["model"]["digest"] == DIGEST
    assert record["skill"]["path"] == "skills/network-fault-isolation/SKILL.md"
    assert record["runtime"]["ollama_ps"][0]["context_length"] == 16384
    stem = records[0].with_suffix("")
    assert stem.with_suffix(".txt").read_text().count("network-fault-isolation")
    assert stem.with_suffix(".svg").read_text().startswith("<svg")


def test_doctor_reports_capabilities_and_tool_call(lab, monkeypatch):
    monkeypatch.setattr(ollama, "Client", fake_ollama([reply(call("dig", name="web.tfi.test"))]))
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0, result.output
    for row in ("model capabilities", "structured tool call", "loaded context"):
        assert row in result.output
    assert "fail" not in result.output
