## Summary

<!-- What changed and the reason. Link the issue: Closes #123 -->

## Checklist

- [ ] `uv run pytest` passes
- [ ] `uv run ruff check src tests` and `uv run ruff format --check src tests` pass
- [ ] `uv run agentskills validate skills/network-fault-isolation` passes
- [ ] A `SKILL.md` change archives the old version, bumps `metadata.version`, and updates the hash tests
- [ ] New fixtures hold lab traffic only, with no personal data
- [ ] The lab boundary stays intact: allowlist, argument lists, closed choices, internal network
- [ ] `CHANGELOG.md` has a line under `Unreleased`
