"""Lab constants, label sets, and Ollama defaults shared across the package."""

from __future__ import annotations

import ipaddress
from pathlib import Path

# Lab boundary. Probes may target only names under LAB_DOMAIN and addresses in LAB_NET.
LAB_DOMAIN = "tfi.test"
LAB_NET = ipaddress.ip_network("10.77.0.0/16")

# Vantage name -> container name. M1 runs every probe from the client.
VANTAGES: dict[str, str] = {"client": "tfi-client"}
LAB_CONTAINERS = ("tfi-client", "tfi-resolver", "tfi-web")
LAB_NETWORK = "tfi-lab_lab"
LAB_RESOLVER = "10.77.2.53"
LAB_CLIENT = "10.77.2.10"
LAB_WEB = "10.77.2.80"

# Read only host state views: (host, view) -> argv. The web image ships busybox; the
# client image ships iproute2. No view lists firewall rules, so a filter fault stays
# hidden and the agent has to infer a filter from packet evidence.
STATE_HOSTS: dict[str, str] = {"web": "tfi-web", "client": "tfi-client"}
STATE_VIEWS = ("sockets", "routes")
STATE_COMMANDS: dict[tuple[str, str], list[str]] = {
    ("web", "sockets"): ["netstat", "-ltn"],
    ("web", "routes"): ["netstat", "-rn"],
    ("client", "sockets"): ["ss", "-ltn"],
    ("client", "routes"): ["ip", "route", "show"],
}
# Docker runs an embedded DNS listener on 127.0.0.11 inside every container on a user
# network. The socket belongs to Docker, not to a lab service.
DOCKER_DNS_ADDR = "127.0.0.11"
# Image holding tcpdump for the wire probe; lab/injector builds the image.
INJECTOR_IMAGE = "tfi-lab/injector:0.1"
# Tool sets offered to the model. core matches Milestone 2; full adds the wire probe
# and the host state probe for Skill v1.
TOOLSETS: dict[str, tuple[str, ...]] = {
    "core": ("dig", "ping", "curl"),
    "full": ("dig", "ping", "curl", "wire", "host_state"),
}
DEFAULT_TOOLSET = "full"

DEFAULT_TARGET = "http://web.tfi.test/"
DEFAULT_MODEL = "qwen3:8b"
DEFAULT_SEED = 7
DEFAULT_PROBE_CAP = 12
DEFAULT_MAX_TURNS = 24
SKILL_NAME = "network-fault-isolation"

# Qwen3 thinking mode sampling with an explicit context window (spec: Inference environment).
OLLAMA_OPTIONS: dict[str, float | int] = {
    "num_ctx": 16384,
    "temperature": 0.6,
    "top_p": 0.95,
    "top_k": 20,
    "min_p": 0.0,
}
KEEP_ALIVE = "15m"
# Seconds before one model request gives up. The final batch lost scenario s09 to a
# request with no timeout: the Mac slept mid request, and the client waited 39 hours.
# A timeout ends the run as model_error instead. Turns in the final batch took 24 to
# 242 s, so 900 s leaves room for a slow turn.
REQUEST_TIMEOUT_S = 900.0

# Closed label set from the corrected fault library (spec v2).
FAULT_LABELS: tuple[str, ...] = (
    "SVC_DOWN",
    "SVC_WRONG_PORT",
    "SVC_LOOPBACK_BIND",
    "FW_DROP_443",
    "MTU_BLACKHOLE",
    "DNS_STALE_RECORD",
    "ROUTE_ASYMMETRY",
    "FW_DROP_ALL",
    "DNS_RESOLVER_DOWN",
    "DNS_WRONG_RESOLVER",
    "L3_CLIENT_NO_ROUTE",
)
ANSWER_LABELS: tuple[str, ...] = (*FAULT_LABELS, "NO_FAULT", "UNDETERMINED")


def repo_root() -> Path:
    """Return the source checkout root (two levels above src/tfi)."""
    return Path(__file__).resolve().parents[2]


def default_skill_dir() -> Path:
    """Prefer the Skill under the working directory, then the one in the checkout."""
    local = Path.cwd() / "skills" / SKILL_NAME
    if (local / "SKILL.md").is_file():
        return local
    return repo_root() / "skills" / SKILL_NAME
