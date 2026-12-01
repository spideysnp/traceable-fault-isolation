import json

import pytest
from conftest import FakeClient, FakeExecutor, call, curl_capture, fixture, reply

from tfi import config
from tfi.agent import (
    MALFORMED_REPROMPT,
    SUBMIT_TOOL,
    Agent,
    AgentSettings,
    evidence_check,
    validate_submission,
)
from tfi.probes import ProbeRunner
from tfi.skill import load_skill

SUBMIT_OK = dict(
    label="NO_FAULT",
    confidence=0.95,
    evidence=["P01", "P02", "P03"],
    rationale="P01 resolves the name, P02 reaches the host, P03 returns HTTP 200.",
)


def make_agent(script, executor=None, **settings):
    client = FakeClient(script)
    runner = ProbeRunner("client", executor=executor or FakeExecutor())
    agent = Agent(client, runner, load_skill(), AgentSettings(**settings))
    return agent, client


def test_normal_run_submits_with_cited_evidence():
    agent, client = make_agent(
        [
            reply(call("dig", name="web.tfi.test")),
            reply(call("ping", host="10.77.2.80")),
            reply(call("curl", url="http://web.tfi.test/")),
            reply(call("submit_diagnosis", **SUBMIT_OK)),
        ]
    )
    record = agent.run("test-normal", truth="NO_FAULT")
    assert record["outcome"] == "submitted"
    assert record["probes_used"] == 3
    assert [p["id"] for p in record["probes"]] == ["P01", "P02", "P03"]
    assert record["evidence_check"]["ok"] is True
    assert record["matches_truth"] is True
    assert record["arm"] == "B"

    first = client.requests[0]
    assert first["options"]["num_ctx"] == 16384 and first["options"]["seed"] == 7
    assert first["think"] is True
    assert '<skill name="network-fault-isolation"' in first["messages"][0]["content"]
    assert [t["function"]["name"] for t in first["tools"]] == [
        "dig",
        "ping",
        "curl",
        "wire",
        "host_state",
        "submit_diagnosis",
    ]
    tool_message = client.requests[1]["messages"][-1]
    assert tool_message["role"] == "tool" and tool_message["tool_name"] == "dig"
    assert json.loads(tool_message["content"])["probe_id"] == "P01"
    # thinking from the current diagnosis goes back to the model within the run
    assert client.requests[1]["messages"][2].thinking == "Checking the layers."


def test_refused_service_flow_with_undetermined_answer():
    stdout, stderr = curl_capture("curl_refused")
    executor = FakeExecutor(
        {
            "dig": (0, fixture("dig_noerror.txt"), ""),
            "ping": (0, fixture("ping_ok.txt"), ""),
            "curl": (7, stdout, stderr),
        }
    )
    agent, _ = make_agent(
        [
            reply(call("dig", name="web.tfi.test")),
            reply(call("ping", host="10.77.2.80")),
            reply(call("curl", url="http://web.tfi.test/")),
            reply(
                call(
                    "submit_diagnosis",
                    label="UNDETERMINED",
                    confidence=0.8,
                    evidence=["P02", "P03"],
                    rationale="P03 refused within one round trip while P02 shows the host up. "
                    "ss -ltn on web would separate SVC_DOWN, SVC_WRONG_PORT, and "
                    "SVC_LOOPBACK_BIND.",
                )
            ),
        ],
        executor=executor,
    )
    record = agent.run("test-refused", truth="SVC_DOWN")
    assert record["probes"][2]["parsed"]["outcome"] == "refused"
    assert record["diagnosis"]["label"] == "UNDETERMINED"
    assert record["matches_truth"] is False


def test_probe_cap_blocks_extra_probes_and_narrows_tools():
    agent, client = make_agent(
        [
            reply(
                call("dig", name="web.tfi.test"),
                call("ping", host="web.tfi.test"),
                call("curl", url="http://web.tfi.test/"),
            ),
            reply(call("submit_diagnosis", **{**SUBMIT_OK, "evidence": ["P01", "P02"]})),
        ],
        probe_cap=2,
    )
    record = agent.run("test-cap")
    assert record["probes_used"] == 2
    assert record["over_cap_requests"] == 1
    assert record["cap_reached"] is True
    assert [t["function"]["name"] for t in client.requests[1]["tools"]] == ["submit_diagnosis"]
    assert "budget exhausted" in client.requests[1]["messages"][-1]["content"]


def test_text_answer_gets_one_nudge_then_stops():
    agent, client = make_agent(
        [reply(content="The service works."), reply(content="The service still works.")],
        schema_fallback=False,
    )
    record = agent.run("test-nudge")
    assert record["outcome"] == "no_submit"
    assert [r["kind"] for r in record["reprompts"]] == ["nudge"]
    assert client.requests[1]["messages"][-1]["content"].startswith("Finish by calling")


PRINTED_CALL = '<tool_call>{"name": "dig", "arguments": {"name": "web.tfi.test"}}</tool_call>'
# Turn 4 of run 20261110T001002Z-normal on the Mac: the tool name, then the arguments.
PRINTED_NAME_THEN_OBJECT = (
    'submit_diagnosis\n{"label": "NO_FAULT", "confidence": 0.99, "evidence": ["P01", "P02", '
    '"P03"], "rationale": "dig (P01) resolved web.tfi.test to 10.77.2.80 with NOERROR. ping '
    "(P02) confirmed 0% loss to 10.77.2.80. curl (P03) connected to HTTP 200 with 1.1ms TCP "
    'latency. All layers (DNS, L3, L7) function normally."}'
)
PRINTED_FORMS = {
    "tool_call tags": PRINTED_CALL,
    "name field": '{"name": "curl", "arguments": {"url": "http://web.tfi.test/"}}',
    "name then object": PRINTED_NAME_THEN_OBJECT,
    "name with parenthesis": 'dig({"name": "web.tfi.test"})',
}


@pytest.mark.parametrize("printed", PRINTED_FORMS.values(), ids=PRINTED_FORMS.keys())
def test_printed_tool_call_gets_the_malformed_reprompt(printed):
    agent, client = make_agent(
        [
            reply(content=printed),
            reply(call("curl", url="http://web.tfi.test/")),
            reply(call("submit_diagnosis", **{**SUBMIT_OK, "evidence": ["P01"]})),
        ],
        schema_fallback=False,
    )
    record = agent.run("test-malformed")
    assert len(record["malformed_tool_calls"]) == 1
    assert [r["kind"] for r in record["reprompts"]] == ["malformed"]
    assert client.requests[1]["messages"][-1]["content"] == MALFORMED_REPROMPT
    assert record["outcome"] == "submitted"


@pytest.mark.parametrize("printed", PRINTED_FORMS.values(), ids=PRINTED_FORMS.keys())
def test_second_printed_tool_call_ends_the_run(printed):
    agent, _ = make_agent([reply(content=printed), reply(content=printed)], schema_fallback=False)
    record = agent.run("test-malformed-twice")
    assert record["outcome"] == "malformed_tool_call"
    assert len(record["malformed_tool_calls"]) == 2


def test_prose_naming_the_tools_gets_the_nudge():
    prose = "dig resolves the name, ping reaches the host, and curl returns HTTP 200."
    agent, _ = make_agent(
        [reply(content=prose), reply(content="The service works.")], schema_fallback=False
    )
    record = agent.run("test-prose")
    assert record["malformed_tool_calls"] == []
    assert [r["kind"] for r in record["reprompts"]] == ["nudge"]
    assert record["outcome"] == "no_submit"


def test_submit_schema_comes_from_the_record_model():
    params = SUBMIT_TOOL["function"]["parameters"]
    assert params["properties"]["label"]["enum"] == list(config.ANSWER_LABELS)
    assert params["properties"]["evidence"]["items"] == {"type": "string"}
    assert params["required"] == ["label", "confidence", "evidence", "rationale"]


def test_invalid_submission_returns_problems_then_accepts_a_fix():
    agent, client = make_agent(
        [
            reply(call("curl", url="http://web.tfi.test/")),
            reply(
                call("submit_diagnosis", label="BROKEN", confidence=3, evidence=[], rationale="")
            ),
            reply(call("submit_diagnosis", **{**SUBMIT_OK, "evidence": ["P01"]})),
        ]
    )
    record = agent.run("test-invalid")
    assert len(record["invalid_submissions"]) == 1
    assert record["outcome"] == "submitted"
    problems = json.loads(client.requests[2]["messages"][-1]["content"])["problems"]
    assert any(p.startswith("label") for p in problems)


def test_rejected_target_reaches_the_model_without_an_id():
    agent, client = make_agent(
        [
            reply(call("curl", url="http://example.com/")),
            reply(call("curl", url="http://web.tfi.test/")),
            reply(call("submit_diagnosis", **{**SUBMIT_OK, "evidence": ["P01"]})),
        ]
    )
    record = agent.run("test-boundary")
    assert len(record["rejected_probes"]) == 1
    assert record["probes"][0]["id"] == "P01"
    assert "outside the lab boundary" in client.requests[1]["messages"][-1]["content"]


def test_unknown_evidence_ids_are_flagged():
    agent, _ = make_agent(
        [
            reply(call("curl", url="http://web.tfi.test/")),
            reply(call("submit_diagnosis", **{**SUBMIT_OK, "evidence": ["P01", "P09"]})),
        ]
    )
    record = agent.run("test-evidence")
    assert record["evidence_check"]["unknown"] == ["P09"]
    assert record["evidence_check"]["ok"] is False


def test_model_error_ends_the_run():
    def boom(_):
        raise ConnectionError("connection refused")

    agent, _ = make_agent([boom])
    record = agent.run("test-model-error")
    assert record["outcome"] == "model_error"
    assert record["errors"][0]["kind"] == "model"


def test_submission_normalizes_ids_and_percent():
    diagnosis, problems = validate_submission(
        {"label": "svc_down", "confidence": "60%", "evidence": "p1, P3", "rationale": "x"}
    )
    assert problems == []
    assert diagnosis.label == "SVC_DOWN"
    assert diagnosis.confidence == 0.6
    assert diagnosis.evidence == ["P01", "P03"]
    assert evidence_check(diagnosis, ["P01", "P02", "P03"])["uncited"] == ["P02"]


# ------------------------------------------------------- schema call (D30)


def schema_reply(payload) -> object:
    content = payload if isinstance(payload, str) else json.dumps(payload)
    return reply(content=content, thinking=None)


def test_printed_submit_goes_straight_to_the_schema_call():
    agent, client = make_agent(
        [
            reply(call("dig", name="web.tfi.test")),
            reply(content=PRINTED_NAME_THEN_OBJECT),
            schema_reply({**SUBMIT_OK, "evidence": ["P01"]}),
        ]
    )
    record = agent.run("test-schema", truth="NO_FAULT")
    assert record["outcome"] == "submitted"
    assert record["diagnosis_channel"] == "schema_call"
    assert record["fallback_reason"] == "printed_submit"
    assert record["reprompts"][-1]["kind"] == "schema_call"
    final = client.requests[-1]
    assert final["format"]["title"] == "Diagnosis"
    assert final["think"] is False and "tools" not in final
    assert record["turns"][-1]["schema_call"] is True
    assert record["matches_truth"] is True


def test_tool_channel_is_recorded_for_a_normal_submit():
    agent, _ = make_agent([reply(call("submit_diagnosis", **{**SUBMIT_OK, "evidence": ["P01"]}))])
    record = agent.run("test-tool-channel")
    # P01 was never run, so the evidence check flags the citation
    assert record["diagnosis_channel"] == "tool"
    assert record["evidence_check"]["ok"] is False


def test_no_submit_after_the_nudge_falls_back_to_the_schema_call():
    agent, _ = make_agent(
        [
            reply(content="The service works."),
            reply(content="Still works."),
            schema_reply({**SUBMIT_OK, "evidence": ["P01"]}),
        ]
    )
    record = agent.run("test-nudge-schema")
    assert record["fallback_reason"] == "no_submit"
    assert record["outcome"] == "submitted"


def test_invalid_schema_reply_keeps_the_original_outcome():
    agent, _ = make_agent([reply(content=PRINTED_NAME_THEN_OBJECT), schema_reply("not json")])
    record = agent.run("test-schema-bad")
    assert record["outcome"] == "malformed_tool_call"
    assert record["diagnosis"] is None
    assert "not JSON" in record["invalid_submissions"][-1]["problems"][0]


def test_core_toolset_offers_only_the_milestone_2_tools():
    agent, client = make_agent(
        [
            reply(call("wire", url="http://web.tfi.test/")),
            reply(call("submit_diagnosis", **{**SUBMIT_OK, "evidence": ["P01"]})),
        ],
        toolset="core",
    )
    record = agent.run("test-core")
    names = [t["function"]["name"] for t in client.requests[0]["tools"]]
    assert names == ["dig", "ping", "curl", "submit_diagnosis"]
    assert record["unknown_tool_calls"] == [{"turn": 1, "name": "wire"}]
    assert record["model"]["toolset"] == "core"
