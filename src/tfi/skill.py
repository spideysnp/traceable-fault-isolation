"""Load and validate the Agent Skill, and build the prompts for an Arm B run.

Validation uses ``skills_ref``, the reference library from the Agent Skills
project, so ``tfi skill check`` and ``agentskills validate`` apply the same rules.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from skills_ref import validate as validate_skill_dir
from skills_ref.errors import ParseError
from skills_ref.parser import find_skill_md, parse_frontmatter

from . import config
from .records import display_path

TOKEN_BUDGET = 2000

BASE_PROMPT = f"""You diagnose network faults inside an isolated Docker lab. You work from the \
client container and run probes only through the tools provided. The lab answers only for names \
under {config.LAB_DOMAIN} and addresses in {config.LAB_NET}.

Each probe result carries an ID such as P01. Base every conclusion on probe results from the \
current run and cite the IDs. Finish by calling submit_diagnosis once."""


class SkillError(Exception):
    """The Skill file is missing or unreadable."""


@dataclass(frozen=True)
class Skill:
    """A loaded Skill: frontmatter fields, body, file hash, and validation results."""

    path: Path
    name: str
    description: str
    license: str | None
    compatibility: str | None
    metadata: dict[str, str]
    body: str
    sha256: str
    errors: tuple[str, ...]
    warnings: tuple[str, ...]

    @property
    def valid(self) -> bool:
        return not self.errors

    @property
    def version(self) -> str | None:
        return self.metadata.get("version")

    @property
    def approx_tokens(self) -> int:
        return approx_tokens(self.body)

    @property
    def short_hash(self) -> str:
        return self.sha256[:12]

    def to_record(self) -> dict[str, Any]:
        """Summary for the run record. The hash ties each run to the exact file bytes."""
        return {
            "name": self.name,
            "version": self.version,
            "path": display_path(self.path),
            "sha256": self.sha256,
            "body_chars": len(self.body),
            "approx_tokens": self.approx_tokens,
            "valid": self.valid,
            "errors": list(self.errors),
            "warnings": list(self.warnings),
        }


def approx_tokens(text: str) -> int:
    """Estimate tokens at about four characters per token for English Markdown."""
    return max(1, round(len(text) / 4))


def load_skill(path: Path | str | None = None) -> Skill:
    """Read SKILL.md, validate the frontmatter, and hash the exact file bytes.

    Args:
        path: Skill folder or SKILL.md file. Defaults to the repository Skill.

    Returns:
        The Skill with any validator errors and project warnings attached.

    Raises:
        SkillError: The file is missing or the frontmatter does not parse.
    """
    target = Path(path) if path else config.default_skill_dir()
    skill_dir = target.parent if target.is_file() else target
    skill_md = find_skill_md(skill_dir)
    if skill_md is None:
        raise SkillError(f"SKILL.md not found in {skill_dir}")
    raw = skill_md.read_bytes()
    try:
        meta, body = parse_frontmatter(raw.decode("utf-8"))
    except (ParseError, UnicodeDecodeError) as exc:
        raise SkillError(f"{skill_md}: {exc}") from exc
    errors = list(validate_skill_dir(skill_dir))
    warnings: list[str] = []
    tokens = approx_tokens(body)
    if tokens > TOKEN_BUDGET:
        warnings.append(f"body holds about {tokens} tokens; the project budget is {TOKEN_BUDGET}")
    metadata = meta.get("metadata") or {}
    return Skill(
        path=skill_md.resolve(),
        name=str(meta.get("name", "")),
        description=" ".join(str(meta.get("description", "")).split()),
        license=meta.get("license"),
        compatibility=meta.get("compatibility"),
        metadata={str(k): str(v) for k, v in dict(metadata).items()},
        body=body,
        sha256=hashlib.sha256(raw).hexdigest(),
        errors=tuple(errors),
        warnings=tuple(warnings),
    )


def build_system_prompt(skill: Skill | None) -> str:
    """Return the system prompt. Arm B places the Skill body inside a ``<skill>`` element."""
    if skill is None:
        return BASE_PROMPT
    version = skill.version or "unversioned"
    return (
        f"{BASE_PROMPT}\n\nFollow the skill below.\n\n"
        f'<skill name="{skill.name}" version="{version}">\n{skill.body}\n</skill>'
    )


def build_user_prompt(target: str) -> str:
    """Return the neutral task prompt. The prompt names the target and no fault."""
    return (
        f"Check whether the service at {target} works from the client. "
        "If something fails, isolate the root cause."
    )
