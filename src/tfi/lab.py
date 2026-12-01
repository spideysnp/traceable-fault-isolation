"""Read only checks on the Docker lab: container state, network isolation, resolver config."""

from __future__ import annotations

import subprocess

from . import config
from .probes import LabError, docker_exec


def _docker(args: list[str], timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            ["docker", *args], capture_output=True, text=True, timeout=timeout, check=False
        )
    except FileNotFoundError as exc:
        raise LabError("docker CLI not found on PATH. Install and start Docker Desktop.") from exc
    except subprocess.TimeoutExpired as exc:
        raise LabError(f"docker {' '.join(args[:2])} timed out after {timeout:g} s") from exc


def docker_server_version() -> str | None:
    proc = _docker(["version", "--format", "{{.Server.Version}}"])
    if proc.returncode != 0:
        return None
    return proc.stdout.strip() or None


def container_states(names: tuple[str, ...] = config.LAB_CONTAINERS) -> dict[str, str]:
    proc = _docker(["inspect", "--format", "{{.Name}} {{.State.Status}}", *names])
    states = dict.fromkeys(names, "missing")
    for line in proc.stdout.splitlines():
        name, _, state = line.strip().lstrip("/").partition(" ")
        if name in states:
            states[name] = state or "unknown"
    return states


def network_internal(name: str = config.LAB_NETWORK) -> bool | None:
    proc = _docker(["network", "inspect", "--format", "{{.Internal}}", name])
    if proc.returncode != 0:
        return None
    return proc.stdout.strip().lower() == "true"


def client_nameservers(container: str = config.VANTAGES["client"]) -> list[str]:
    raw = docker_exec(container, ["cat", "/etc/resolv.conf"], 10.0)
    return [
        line.split()[1]
        for line in raw.stdout.splitlines()
        if line.strip().startswith("nameserver") and len(line.split()) > 1
    ]


def image_present(image: str = config.INJECTOR_IMAGE) -> bool:
    """Return True if the local Docker image store holds the image."""
    return _docker(["image", "inspect", "--format", "{{.Id}}", image]).returncode == 0
