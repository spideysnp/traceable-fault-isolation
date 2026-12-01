"""Arm B agent loop on Ollama native tool calling, with the Skill in the system prompt.

The loop uses no agent framework. Each turn follows the same sequence:

1. The loop sends the transcript and the offered tools to Ollama.
2. The loop appends the reply, including thinking, to the transcript.
3. Each structured tool call runs through the probe layer, and the typed result
   returns to the model as a tool message with a probe ID.
4. A valid ``submit_diagnosis`` call ends the run. A limit or an error ends the
   run with a named outcome instead.

The run record captures every turn, probe, reprompt, and validation failure, so
a reviewer can trace each claim in the final answer to a probe result.
"""

from __future__ import annotations

import json
import os
import platform
import re
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol
from urllib.request import ProxyHandler, build_opener

import httpx
import ollama
from pydantic import BaseModel, Field, ValidationError, field_validator

from . import __version__, config
from .probes import DIG_TYPES, LabError, ProbeError, ProbeResult, ProbeRunner
from .records import RECORD_SCHEMA, to_jsonable, utc_now
from .skill import Skill, build_system_prompt, build_user_prompt

# Errors ending a run as ``model_error``. Programming errors still raise, so a
# bug surfaces as a traceback instead of a silent failed run.
MODEL_ERRORS: tuple[type[BaseException], ...] = (
    ollama.ResponseError,  # HTTP error status from the server, e.g. an unknown model
    ollama.RequestError,  # invalid request built by the client library
    ConnectionError,  # the client library raises ConnectionError for an unreachable server
    httpx.HTTPError,  # transport errors the client library passes through unchanged
)

# --------------------------------------------------------------- final record

_PROBE_ID = re.compile(r"\s*[Pp]\s*0*(\d{1,3})\s*")
_TOOL_NAMES = "dig|ping|curl|wire|host_state|submit_diagnosis"
# A reply printing a tool call as text instead of using the tool interface. Three forms
# count: <tool_call> tags, a JSON object with a "name" field naming a tool, and a tool
# name at the start of a line followed by the argument object. qwen3:8b printed the
# third form on the first Mac run (Nov 9, 2026).
_TEXT_TOOL_CALL = re.compile(
    rf"<tool_call>"
    rf"|\"name\"\s*:\s*\"(?:{_TOOL_NAMES})\""
    rf"|^[ \t>`*]*(?:{_TOOL_NAMES})[`*]*\s*\(?\s*\{{",
    re.MULTILINE,
)
# A printed call naming submit_diagnosis carries a decided answer; the schema call
# (decision D30) recovers the answer through a constrained output instead of a reprompt.
_PRINTED_SUBMIT = re.compile(r"submit_diagnosis")


def normalize_probe_id(value: Any) -> str:
    """Normalize spellings such as ``p1`` or ``P001`` to the canonical ``P01`` form."""
    text = str(value)
    match = _PROBE_ID.fullmatch(text)
    return f"P{int(match.group(1)):02d}" if match else text.strip()


class Diagnosis(BaseModel):
    """Final answer record carried by ``submit_diagnosis``.

    The same model defines the tool schema the model sees and validates the
    arguments the model sends, so the schema and the validation rules cannot drift.
    """

    label: Literal[config.ANSWER_LABELS] = Field(  # type: ignore[valid-type]
        description="One fault label, NO_FAULT, or UNDETERMINED."
    )
    confidence: float = Field(
        ge=0.0, le=1.0, description="Probability from 0 to 1 of a correct label."
    )
    evidence: list[str] = Field(
        min_length=1,
        description='Probe IDs from the current run supporting the label, e.g. ["P01", "P03"].',
    )
    rationale: str = Field(
        min_length=1,
        description="Two to four sentences tying each cited probe to the label. For "
        "UNDETERMINED, name the remaining candidates and the discriminating probe.",
    )

    @field_validator("label", mode="before")
    @classmethod
    def _label(cls, value: Any) -> Any:
        # Accept "svc down" or "svc_down" for SVC_DOWN; the Literal check follows.
        return value.strip().upper().replace(" ", "_") if isinstance(value, str) else value

    @field_validator("confidence", mode="before")
    @classmethod
    def _confidence(cls, value: Any) -> Any:
        # Accept "0.8" and "80%". A bare 80 still fails the range check on purpose.
        if isinstance(value, str):
            text = value.strip()
            try:
                number = float(text.rstrip("%"))
            except ValueError:
                return value
            return number / 100.0 if text.endswith("%") else number
        return value

    @field_validator("evidence", mode="before")
    @classmethod
    def _evidence(cls, value: Any) -> Any:
        # Accept a comma separated string as well as a list.
        if isinstance(value, str):
            value = [part for part in re.split(r"[,\s]+", value) if part]
        if isinstance(value, list | tuple):
            return [normalize_probe_id(item) for item in value if str(item).strip()]
        return value


def validate_submission(arguments: dict[str, Any]) -> tuple[Diagnosis | None, list[str]]:
    """Validate ``submit_diagnosis`` arguments.

    Returns:
        The record and an empty list, or ``None`` and readable problem strings.
    """
    try:
        return Diagnosis.model_validate(arguments), []
    except ValidationError as exc:
        problems = [
            f"{'.'.join(str(p) for p in err['loc']) or 'record'}: {err['msg']}"
            for err in exc.errors()
        ]
        return None, problems


def evidence_check(diagnosis: Diagnosis, probe_ids: list[str]) -> dict[str, Any]:
    """Compare cited probe IDs with the probes the run actually executed.

    A cited ID absent from the run marks a fabricated citation. M1 flags the
    citation in the record and keeps the answer, so the metric stays observable.
    """
    cited = list(dict.fromkeys(diagnosis.evidence))
    unknown = [pid for pid in cited if pid not in probe_ids]
    return {
        "cited": cited,
        "unknown": unknown,
        "uncited": [pid for pid in probe_ids if pid not in cited],
        "ok": not unknown,
    }


# ----------------------------------------------------------------- tool schemas
#
# The ollama package can convert a typed Python function into a tool schema, but
# the converter keeps only ``type`` and ``description`` per parameter. The probe
# tools need ``enum`` lists to keep a small model inside the allowed values, so
# the probe schemas stay explicit. The submit schema derives from ``Diagnosis``.

# Parameter keys the Ollama ``Tool`` type keeps.
_TOOL_PROPERTY_KEYS = ("type", "items", "description", "enum")


def _tool(name: str, description: str, properties: dict, required: list[str]) -> dict:
    """Wrap parameter definitions in the function tool envelope Ollama expects."""
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {"type": "object", "properties": properties, "required": required},
        },
    }


def model_tool(name: str, description: str, model: type[BaseModel]) -> dict:
    """Build an Ollama tool schema from a Pydantic model's JSON schema."""
    schema = model.model_json_schema()
    properties = {
        key: {k: v for k, v in spec.items() if k in _TOOL_PROPERTY_KEYS}
        for key, spec in schema["properties"].items()
    }
    return _tool(name, description, properties, list(schema.get("required", [])))


DIG_TOOL = _tool(
    "dig",
    "Query DNS from the client with dig. Reports the response status, the answer records, "
    "and the answering server. Uses the client resolver unless server is set.",
    {
        "name": {"type": "string", "description": "Hostname under tfi.test, e.g. web.tfi.test"},
        "record_type": {
            "type": "string",
            "enum": list(DIG_TYPES),
            "description": "Record type. Default A.",
        },
        "server": {
            "type": "string",
            "description": "Optional resolver IPv4 address in 10.77.0.0/16 to query directly.",
        },
    },
    ["name"],
)
PING_TOOL = _tool(
    "ping",
    "Send ICMP echo requests from the client with ping. Reports replies, loss, round trip "
    "time, TTL, and any ICMP error with the reporting address.",
    {
        "host": {
            "type": "string",
            "description": "Hostname under tfi.test or an IPv4 address in 10.77.0.0/16.",
        },
        "count": {"type": "integer", "description": "Echo requests to send, 1 to 5. Default 3."},
    },
    ["host"],
)
CURL_TOOL = _tool(
    "curl",
    "Fetch a URL from the client with curl. Reports the TCP connect result (connected, refused, "
    "connect_timeout, transfer_timeout, dns_failure), the HTTP status, and a timing breakdown.",
    {"url": {"type": "string", "description": "http:// or https:// URL on a lab host."}},
    ["url"],
)
WIRE_TOOL = _tool(
    "wire",
    "Capture packets on the client interface while curl fetches the URL once, then classify "
    "the exchange from the packets: the DNS server asked and the DNS outcome, ARP resolution "
    "of the address, and the answer to the TCP SYN (SYN-ACK, RST, ICMP unreachable with type "
    "and code, or silence). Separates causes the curl error text cannot separate.",
    {
        "url": {
            "type": "string",
            "description": "http:// URL on a lab host, e.g. http://web.tfi.test/",
        }
    },
    ["url"],
)
HOST_STATE_TOOL = _tool(
    "host_state",
    "Show one read only view of a lab host: the listening TCP sockets or the routing table. "
    "No view shows firewall rules.",
    {
        "host": {"type": "string", "enum": list(config.STATE_HOSTS), "description": "Lab host."},
        "view": {
            "type": "string",
            "enum": list(config.STATE_VIEWS),
            "description": "sockets: listening TCP sockets. routes: the routing table.",
        },
    },
    ["host", "view"],
)
SUBMIT_TOOL = model_tool(
    "submit_diagnosis",
    "Submit the final diagnosis. Call once, after the probes support a conclusion or show "
    "the inability of the available tools to separate the remaining candidates.",
    Diagnosis,
)
TOOLS_BY_NAME = {
    "dig": DIG_TOOL,
    "ping": PING_TOOL,
    "curl": CURL_TOOL,
    "wire": WIRE_TOOL,
    "host_state": HOST_STATE_TOOL,
}
PROBE_TOOLS = [TOOLS_BY_NAME[name] for name in config.TOOLSETS["core"]]
PROBE_TOOL_NAMES = set(config.TOOLSETS["full"])

# ----------------------------------------------------------------- reporting


class Reporter(Protocol):
    """Receives run events. The console reporter renders the events; tests ignore the events."""

    def run_start(self, info: dict[str, Any]) -> None: ...
    def turn_start(self, index: int, tools: list[str]) -> None: ...
    def turn_end(self, turn: dict[str, Any]) -> None: ...
    def probe(self, result: ProbeResult, used: int, cap: int) -> None: ...
    def probe_rejected(self, tool: str, args: dict[str, Any], reason: str) -> None: ...
    def note(self, kind: str, text: str) -> None: ...
    def run_end(self, record: dict[str, Any]) -> None: ...


class NullReporter:
    """Reporter discarding every event."""

    def run_start(self, info: dict[str, Any]) -> None: ...
    def turn_start(self, index: int, tools: list[str]) -> None: ...
    def turn_end(self, turn: dict[str, Any]) -> None: ...
    def probe(self, result: ProbeResult, used: int, cap: int) -> None: ...
    def probe_rejected(self, tool: str, args: dict[str, Any], reason: str) -> None: ...
    def note(self, kind: str, text: str) -> None: ...
    def run_end(self, record: dict[str, Any]) -> None: ...


# --------------------------------------------------------------------- agent


@dataclass
class AgentSettings:
    """Model, target, and limits for one run. Defaults follow the locked spec."""

    model: str = config.DEFAULT_MODEL
    target: str = config.DEFAULT_TARGET
    probe_cap: int = config.DEFAULT_PROBE_CAP
    max_turns: int = config.DEFAULT_MAX_TURNS
    seed: int = config.DEFAULT_SEED
    think: bool = True
    toolset: str = config.DEFAULT_TOOLSET
    schema_fallback: bool = True  # decision D30: constrained final call after a missed submit
    keep_alive: str = config.KEEP_ALIVE
    options: dict[str, Any] = field(default_factory=lambda: dict(config.OLLAMA_OPTIONS))

    def request_options(self) -> dict[str, Any]:
        """Options for every request. ``num_ctx`` travels with each call on purpose."""
        return {**self.options, "seed": self.seed}

    def probe_tools(self) -> list[dict]:
        """Tool schemas of the configured tool set, in a fixed order."""
        if self.toolset not in config.TOOLSETS:
            raise ValueError(f"unknown toolset {self.toolset!r}; use {', '.join(config.TOOLSETS)}")
        return [TOOLS_BY_NAME[name] for name in config.TOOLSETS[self.toolset]]


# One reprompt per kind, as the spec allows: a reply without a tool call, and a
# reply printing a tool call as text.
NUDGE = "Finish by calling submit_diagnosis. Cite only probe IDs from the current run."
MALFORMED_REPROMPT = (
    "Your last reply wrote a tool call as text. Call the tool through the tool interface instead."
)
SCHEMA_PROMPT = (
    "Return the final diagnosis now as one JSON object with the fields label, confidence, "
    "evidence, and rationale. Base the answer on the probe results above, follow the evidence "
    "rule, and cite only probe IDs from this run."
)


def _tool_message(name: str, payload: dict[str, Any]) -> dict[str, Any]:
    return {"role": "tool", "tool_name": name, "content": json.dumps(payload)}


def _ns_to_ms(value: int | None) -> float | None:
    return round(value / 1e6, 1) if value else None


@dataclass
class _Run:
    """Mutable state of one run."""

    messages: list[Any]
    record: dict[str, Any]
    probes_used: int = 0
    diagnosis: Diagnosis | None = None
    channel: str | None = None  # tool or schema_call
    reprompted: set[str] = field(default_factory=set)


class Agent:
    """One diagnosis run: a single user request followed by tool rounds."""

    def __init__(
        self,
        client: Any,
        runner: ProbeRunner,
        skill: Skill | None,
        settings: AgentSettings | None = None,
        reporter: Reporter | None = None,
    ) -> None:
        """Bind the run dependencies.

        Args:
            client: An ``ollama.Client`` or any object with the same ``chat`` signature.
            runner: Probe runner bound to the client vantage.
            skill: Loaded Skill for Arm B, or ``None`` for a run without the Skill.
            settings: Model, target, and limits. Defaults follow the spec.
            reporter: Event sink for console output.
        """
        self.client = client
        self.runner = runner
        self.skill = skill
        self.settings = settings or AgentSettings()
        self.reporter = reporter or NullReporter()

    # -- public ---------------------------------------------------------------

    def run(
        self,
        run_id: str,
        truth: str | None = None,
        label: str | None = None,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Run one diagnosis and return the run record.

        Args:
            run_id: Identifier for the record and the console exports.
            truth: Ground truth label for scoring. The model never receives the value.
            label: Short operator label, e.g. ``normal`` or ``svc-down``.
            meta: Runtime facts gathered by the caller, e.g. Ollama version and digest.

        Returns:
            The run record. ``outcome`` names how the run ended: ``submitted``,
            ``no_submit``, ``malformed_tool_call``, ``turn_limit``, ``model_error``,
            or ``lab_error``.
        """
        s = self.settings
        system = build_system_prompt(self.skill)
        user = build_user_prompt(s.target)
        state = _Run(
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
            record=self._new_record(run_id, truth, label, system, user, dict(meta or {})),
        )
        record = state.record
        self.reporter.run_start(self._start_info(record))

        started = time.perf_counter()
        outcome = "turn_limit"
        tools = s.probe_tools()
        index = 0
        for index in range(1, s.max_turns + 1):
            # After the cap, the model sees only submit_diagnosis.
            budget_left = state.probes_used < s.probe_cap
            offered = [*tools, SUBMIT_TOOL] if budget_left else [SUBMIT_TOOL]
            try:
                message = self._chat(index, offered, state)
            except MODEL_ERRORS as exc:
                self.reporter.turn_end({"index": index, "error": str(exc)})
                record["errors"].append({"turn": index, "kind": "model", "error": str(exc)})
                outcome = "model_error"
                break

            calls = list(message.tool_calls or [])
            if not calls:
                content = message.content or ""
                if (
                    s.schema_fallback
                    and _TEXT_TOOL_CALL.search(content)
                    and _PRINTED_SUBMIT.search(content)
                ):
                    outcome = "printed_submit"
                    break
                stop = self._reprompt(index, content, state)
                if stop:
                    outcome = stop
                    break
                continue

            try:
                for call in calls:
                    self._handle_call(index, call, state)
                    if state.diagnosis is not None:
                        break
            except LabError as exc:
                record["errors"].append({"turn": index, "kind": "lab", "error": str(exc)})
                self.reporter.note("lab", str(exc))
                outcome = "lab_error"
                break
            if state.diagnosis is not None:
                outcome = "submitted"
                break

        fallback = ("printed_submit", "malformed_tool_call", "no_submit", "turn_limit")
        if state.diagnosis is None and s.schema_fallback and outcome in fallback:
            record["fallback_reason"] = outcome
            if self._schema_submit(index + 1, state):
                outcome = "submitted"
            elif outcome == "printed_submit":
                outcome = "malformed_tool_call"
        self._finish(state, outcome, time.perf_counter() - started, truth)
        self.reporter.run_end(record)
        return record

    # -- steps ----------------------------------------------------------------

    def _chat(self, index: int, offered: list[dict], state: _Run) -> Any:
        """Send the transcript, log the turn, and append the reply to the transcript."""
        s = self.settings
        names = [tool["function"]["name"] for tool in offered]
        self.reporter.turn_start(index, names)
        began = time.perf_counter()
        response = self.client.chat(
            model=s.model,
            messages=state.messages,
            tools=offered,
            think=s.think,
            options=s.request_options(),
            keep_alive=s.keep_alive,
        )
        message = response.message
        # The reply keeps the thinking text, as the Ollama tool calling docs show. The
        # Qwen chat template drops thinking from turns before the latest user
        # message, so earlier reasoning leaves the context after a reprompt.
        state.messages.append(message)
        calls = list(message.tool_calls or [])
        turn = {
            "index": index,
            "tools_offered": names,
            "thinking": message.thinking,
            "content": message.content,
            "tool_calls": [
                {"name": c.function.name, "arguments": dict(c.function.arguments or {})}
                for c in calls
            ],
            "prompt_eval_count": getattr(response, "prompt_eval_count", None),
            "eval_count": getattr(response, "eval_count", None),
            "total_ms": _ns_to_ms(getattr(response, "total_duration", None)),
            "eval_ms": _ns_to_ms(getattr(response, "eval_duration", None)),
            "wall_ms": round((time.perf_counter() - began) * 1000.0, 1),
            "done_reason": getattr(response, "done_reason", None),
        }
        state.record["turns"].append(turn)
        self.reporter.turn_end(turn)
        if message.content and _TEXT_TOOL_CALL.search(message.content):
            state.record["malformed_tool_calls"].append(
                {"turn": index, "excerpt": message.content[:500]}
            )
            self.reporter.note("malformed", "tool call printed as text; logged")
        return message

    def _reprompt(self, index: int, content: str, state: _Run) -> str | None:
        """Answer a reply without a structured tool call.

        Each kind of miss gets one reprompt. A second miss of the same kind ends
        the run, and the returned string names the outcome.
        """
        malformed = bool(_TEXT_TOOL_CALL.search(content))
        kind = "malformed" if malformed else "nudge"
        if kind in state.reprompted:
            return "malformed_tool_call" if malformed else "no_submit"
        state.reprompted.add(kind)
        text = MALFORMED_REPROMPT if malformed else NUDGE
        state.messages.append({"role": "user", "content": text})
        state.record["reprompts"].append({"turn": index, "kind": kind, "text": text})
        self.reporter.note("reprompt", text)
        return None

    def _handle_call(self, index: int, call: Any, state: _Run) -> None:
        """Answer one tool call with a tool message, a probe result, or the final record."""
        cap = self.settings.probe_cap
        record = state.record
        name = call.function.name
        args = dict(call.function.arguments or {})

        if name == "submit_diagnosis":
            diagnosis, problems = validate_submission(args)
            if diagnosis is not None:
                state.diagnosis = diagnosis
                state.channel = "tool"
                return
            # The model sees the problems and may submit again in a later turn.
            record["invalid_submissions"].append(
                {"turn": index, "arguments": args, "problems": problems}
            )
            self.reporter.note("invalid", "; ".join(problems))
            payload = {"error": "submission failed validation", "problems": problems}
            state.messages.append(_tool_message(name, payload))
            return

        if name not in config.TOOLSETS[self.settings.toolset]:
            record["unknown_tool_calls"].append({"turn": index, "name": name})
            state.messages.append(_tool_message(name, {"error": f"unknown tool {name}"}))
            return

        if state.probes_used >= cap:
            record["over_cap_requests"] += 1
            used = f"{state.probes_used} of {cap}"
            self.reporter.note("cap", f"probe budget used: {used}")
            error = f"probe budget exhausted: {used} used. Call submit_diagnosis now."
            state.messages.append(_tool_message(name, {"error": error}))
            return

        try:
            result = self.runner.run(name, args)
        except ProbeError as exc:
            # A rejected request consumes no probe ID and no budget.
            record["rejected_probes"].append(
                {"turn": index, "tool": name, "arguments": args, "reason": str(exc)}
            )
            self.reporter.probe_rejected(name, args, str(exc))
            state.messages.append(_tool_message(name, {"error": str(exc)}))
            return
        state.probes_used += 1
        record["probes"].append(result.to_dict())
        self.reporter.probe(result, state.probes_used, cap)
        state.messages.append(_tool_message(name, result.for_model(state.probes_used, cap)))

    def _schema_submit(self, index: int, state: _Run) -> bool:
        """Ask for the diagnosis once more through an output constrained by the schema.

        Ollama structured outputs restrict the reply to JSON matching ``Diagnosis``, so
        the answer cannot arrive as a printed tool call. Thinking stays off for the call:
        the transcript already holds the probes and the reasoning.

        Returns:
            True after a valid diagnosis, else False with the problem in the record.
        """
        s = self.settings
        record = state.record
        state.messages.append({"role": "user", "content": SCHEMA_PROMPT})
        record["reprompts"].append({"turn": index, "kind": "schema_call", "text": SCHEMA_PROMPT})
        self.reporter.note("schema", "final answer requested through the Diagnosis JSON schema")
        self.reporter.turn_start(index, ["format: Diagnosis JSON schema"])
        began = time.perf_counter()
        try:
            response = self.client.chat(
                model=s.model,
                messages=state.messages,
                format=Diagnosis.model_json_schema(),
                think=False,
                options=s.request_options(),
                keep_alive=s.keep_alive,
            )
        except MODEL_ERRORS as exc:
            record["errors"].append({"turn": index, "kind": "model", "error": str(exc)})
            return False
        message = response.message
        state.messages.append(message)
        turn = {
            "index": index,
            "tools_offered": [],
            "schema_call": True,
            "thinking": message.thinking,
            "content": message.content,
            "tool_calls": [],
            "prompt_eval_count": getattr(response, "prompt_eval_count", None),
            "eval_count": getattr(response, "eval_count", None),
            "total_ms": _ns_to_ms(getattr(response, "total_duration", None)),
            "eval_ms": _ns_to_ms(getattr(response, "eval_duration", None)),
            "wall_ms": round((time.perf_counter() - began) * 1000.0, 1),
            "done_reason": getattr(response, "done_reason", None),
        }
        record["turns"].append(turn)
        self.reporter.turn_end(turn)
        try:
            args = json.loads(message.content or "")
        except json.JSONDecodeError as exc:
            problems = [f"schema call reply is not JSON: {exc}"]
            record["invalid_submissions"].append(
                {"turn": index, "arguments": None, "problems": problems}
            )
            return False
        diagnosis, problems = validate_submission(args if isinstance(args, dict) else {})
        if diagnosis is None:
            record["invalid_submissions"].append(
                {"turn": index, "arguments": args, "problems": problems}
            )
            self.reporter.note("invalid", "; ".join(problems))
            return False
        state.diagnosis = diagnosis
        state.channel = "schema_call"
        return True

    # -- record ---------------------------------------------------------------

    def _new_record(
        self,
        run_id: str,
        truth: str | None,
        label: str | None,
        system: str,
        user: str,
        meta: dict[str, Any],
    ) -> dict[str, Any]:
        """Start the run record with the configuration behind the run."""
        s = self.settings
        return {
            "schema": RECORD_SCHEMA,
            "run_id": run_id,
            "label": label,
            "arm": "B" if self.skill else "A",
            "started_at": utc_now(),
            "target": s.target,
            "truth": truth,
            "prompt": {"system": system, "user": user},
            "skill": self.skill.to_record() if self.skill else None,
            "model": {
                "name": s.model,
                "digest": meta.pop("model_digest", None),
                "think": s.think,
                "toolset": s.toolset,
                "tools": list(config.TOOLSETS[s.toolset]),
                "schema_fallback": s.schema_fallback,
                "options": s.request_options(),
                "keep_alive": s.keep_alive,
            },
            "runtime": {
                "tfi_version": __version__,
                "python": sys.version.split()[0],
                "platform": platform.platform(),
                **meta,
            },
            "limits": {"probe_cap": s.probe_cap, "max_turns": s.max_turns},
            "probes": [],
            "rejected_probes": [],
            "turns": [],
            "reprompts": [],
            "malformed_tool_calls": [],
            "invalid_submissions": [],
            "unknown_tool_calls": [],
            "over_cap_requests": 0,
            "errors": [],
            "diagnosis": None,
            "evidence_check": None,
            "outcome": None,
        }

    def _start_info(self, record: dict[str, Any]) -> dict[str, Any]:
        s = self.settings
        return {
            "run_id": record["run_id"],
            "target": s.target,
            "model": s.model,
            "digest": record["model"]["digest"],
            "ollama_version": record["runtime"].get("ollama_version"),
            "options": record["model"]["options"],
            "think": s.think,
            "skill": self.skill,
            "probe_cap": s.probe_cap,
            "vantage": f"{self.runner.vantage} ({self.runner.container})",
        }

    def _finish(self, state: _Run, outcome: str, seconds: float, truth: str | None) -> None:
        """Close the record with timing, totals, the diagnosis, and the evidence check."""
        record = state.record
        turns = record["turns"]
        record["finished_at"] = utc_now()
        record["wall_s"] = round(seconds, 2)
        record["probes_used"] = state.probes_used
        record["cap_reached"] = state.probes_used >= self.settings.probe_cap
        record["outcome"] = outcome
        record["diagnosis_channel"] = state.channel
        record["transcript"] = to_jsonable(state.messages)
        record["tokens"] = {
            "first_prompt_eval": turns[0].get("prompt_eval_count") if turns else None,
            "prompt_eval_total": sum(t.get("prompt_eval_count") or 0 for t in turns),
            "eval_total": sum(t.get("eval_count") or 0 for t in turns),
        }
        if state.diagnosis is not None:
            record["diagnosis"] = state.diagnosis.model_dump()
            record["evidence_check"] = evidence_check(state.diagnosis, self.runner.ids)
        if truth:
            record["matches_truth"] = bool(state.diagnosis and state.diagnosis.label == truth)


# ------------------------------------------------------------ Ollama helpers


def ollama_base_url(host: str | None = None) -> str:
    """Resolve the Ollama URL from an argument, ``OLLAMA_HOST``, or the default port."""
    value = (host or os.environ.get("OLLAMA_HOST") or "127.0.0.1:11434").strip()
    if "://" not in value:
        value = "http://" + value
    scheme, rest = value.split("://", 1)
    hostport = rest.split("/", 1)[0]
    # A server bound to 0.0.0.0 answers on the loopback address.
    if hostport.startswith("0.0.0.0"):
        hostport = "127.0.0.1" + hostport[len("0.0.0.0") :]
    if ":" not in hostport.rsplit("]", 1)[-1]:
        hostport += ":11434"
    return f"{scheme}://{hostport}"


def ollama_version(base_url: str) -> str | None:
    """Return the server version, or ``None`` if the server does not answer.

    The ollama package exposes no version call, so the helper reads
    ``/api/version`` directly. The opener skips proxy settings because the
    server runs on the local machine.
    """
    opener = build_opener(ProxyHandler({}))
    try:
        with opener.open(f"{base_url}/api/version", timeout=5) as response:
            return json.loads(response.read().decode()).get("version")
    except (OSError, ValueError):
        return None


def model_digest(client: Any, model: str) -> str | None:
    """Return the digest of a pulled model, or ``None`` if the model is missing."""
    wanted = {model, f"{model}:latest"}
    for entry in client.list().models:
        if entry.model in wanted:
            return entry.digest
    return None


def model_capabilities(client: Any, model: str) -> list[str]:
    """Return the capabilities Ollama reports for a model, e.g. ``tools`` and ``thinking``."""
    return list(client.show(model).capabilities or [])


def loaded_models(client: Any) -> list[dict[str, Any]]:
    """Summarize ``ollama ps``: memory placement and context length per loaded model."""
    rows = []
    for entry in client.ps().models:
        size = int(entry.size or 0)
        vram = int(entry.size_vram or 0)
        rows.append(
            {
                "model": entry.model,
                "digest": entry.digest,
                "size_bytes": size,
                "size_vram_bytes": vram,
                "gpu_share": round(vram / size, 3) if size else None,
                "context_length": entry.context_length,
                "expires_at": entry.expires_at.isoformat() if entry.expires_at else None,
            }
        )
    return rows


def tool_call_smoke(client: Any, settings: AgentSettings) -> dict[str, Any]:
    """Check decision D13: the model returns a structured tool call, not printed text."""
    started = time.perf_counter()
    response = client.chat(
        model=settings.model,
        messages=[
            {
                "role": "user",
                "content": "Use the dig tool to look up the A record for web.tfi.test. "
                "Call the tool now.",
            }
        ],
        tools=[DIG_TOOL],
        think=settings.think,
        options=settings.request_options(),
        keep_alive=settings.keep_alive,
    )
    calls = list(response.message.tool_calls or [])
    return {
        "ok": any(c.function.name == "dig" for c in calls),
        "malformed": bool(_TEXT_TOOL_CALL.search(response.message.content or "")),
        "calls": [
            {"name": c.function.name, "arguments": dict(c.function.arguments or {})} for c in calls
        ],
        "seconds": round(time.perf_counter() - started, 1),
        "eval_count": response.eval_count,
    }
