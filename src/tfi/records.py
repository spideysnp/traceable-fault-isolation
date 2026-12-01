"""Timestamps, run IDs, paths, and JSON serialization for run records."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, is_dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# Version of the run record layout. Analysis scripts check the value before reading.
RECORD_SCHEMA = "tfi.run/0.1"


def utc_now() -> str:
    """Return the current UTC time in ISO 8601 with milliseconds and a Z suffix."""
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def make_run_id(label: str | None = None) -> str:
    """Return a sortable run ID: a UTC timestamp plus an optional label slug."""
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    if not label:
        return stamp
    slug = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")[:40]
    return f"{stamp}-{slug}" if slug else stamp


def to_jsonable(value: Any) -> Any:
    """Convert pydantic models, dataclasses, paths, and datetimes for json.dumps."""
    if hasattr(value, "model_dump"):
        return to_jsonable(value.model_dump(exclude_none=True))
    if is_dataclass(value) and not isinstance(value, type):
        return to_jsonable(asdict(value))
    if isinstance(value, dict):
        return {str(k): to_jsonable(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [to_jsonable(v) for v in value]
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    return value


def display_path(path: Path | str) -> str:
    """Show a path relative to the working directory, or under ~ for the home folder.

    Console exports and run records end up in a public repository, so the helper
    keeps the local account name out of both.
    """
    resolved = Path(path).expanduser().resolve()
    for base, prefix in ((Path.cwd().resolve(), ""), (Path.home().resolve(), "~/")):
        try:
            return prefix + str(resolved.relative_to(base))
        except ValueError:
            continue
    return str(resolved)


def write_json(path: Path, data: Any) -> Path:
    """Write data as indented UTF-8 JSON and create parent folders as needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(to_jsonable(data), indent=2, ensure_ascii=False) + "\n")
    return path
