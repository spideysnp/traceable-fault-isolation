# Contributing

Thanks for helping with Traceable Fault Isolation. The guide covers setup, checks, and the rules that keep diagnoses traceable.

## Setup

```bash
uv sync
cp .env.example .env
```

The unit tests need neither Docker nor Ollama. Live runs need the lab and the model; see [Installation](README.md#quickstart).

## Checks

Run every check before opening a pull request. CI runs the same commands.

```bash
uv run pytest
uv run ruff check src tests
uv run ruff format --check src tests
uv run agentskills validate skills/network-fault-isolation
```

## Rules

### Lab boundary

- Keep the allowlist in the probe layer. A probe accepts only names under `tfi.test` and addresses in `10.77.0.0/16`.
- Run commands as argument lists through `docker exec`. Do not pass model output through a shell.
- Give the model closed choices. The model picks a tool, a target, and a view; the model never supplies a command.
- Keep `internal: true` on the Compose network.

### Probes and parsers

- A new tool needs a parser, a typed result, and tests against recorded output in `tests/fixtures/`.
- Record fixtures from the lab or from local test servers only. A fixture must not hold traffic from another network, credentials, hostnames of real machines, or personal data.

### Skill changes

The run record stores the SHA256 of `SKILL.md`, so every edit changes the provenance of later runs.

1. Copy the current Skill folder to `skills/archive/vX.Y/` before a change to the Skill body.
2. Bump `metadata.version` in the frontmatter.
3. Run `uv run tfi skill check --prompt` and confirm the validator passes.
4. Update the hash assertions in `tests/test_skill.py` and the Skill section of the README.
5. Add an entry to `CHANGELOG.md`.

### Scenarios

A new scenario in `scripts/final-experiments.sh` needs an injection, a check that the fault took effect, and a reset step. A run with a failed fault check stays out of scoring.

## Commits and pull requests

- Write the commit summary in the imperative mood, under 72 characters.
- Keep one logical change per pull request.
- Fill in the pull request template, and link the issue the change resolves.
- Add a line under `Unreleased` in `CHANGELOG.md` for any change a user or a reviewer would notice.

## Reporting issues

Use the issue templates for bugs and feature requests. Report security problems through [SECURITY.md](SECURITY.md), not through a public issue.

## Code of conduct

Participation follows the [Code of Conduct](CODE_OF_CONDUCT.md).
