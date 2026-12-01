# Changelog

All notable changes to the project are documented in the file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, and the changelog
- GitHub Actions workflow for lint, tests, Skill validation, and lab image builds
- Issue and pull request templates
- `.env.example` for `OLLAMA_HOST`
- `.gitattributes` for LF line endings and binary pcap fixtures
- `results/` with the run records, captures, verification output, and scores of the Milestone 2 and final batches
- `assets/demo-s03.png`, rendered from the published s03 run record
- `CITATION.cff`

### Changed

- README restructured for public use: quickstart, demo image, experiment section with terms, collapsible reference, module and script maps
- Research question narrowed to the measured comparison; known limits name the combined change of Skill, tools, and schema recovery
- `LICENSE` and package metadata name the project contributors
- Skill frontmatter drops the `author` field. File hashes changed from `c338a26251b6` to `444849d60a6c` for v1.0 and from `1c0b76d91c5a` to `e214b19bacbd` for v0.1; the Skill bodies stay byte identical, and the run records carry the old hashes.
- `.gitignore` excludes `.env` files and editor folders
- Fixture notes no longer point at the removed planning documents

### Removed

- `docs/` planning documents

## [0.2.0]

### Added

- Agent Skill v1.0 with a signature table, a confirming probe per row, and confidence bands
- `wire` probe: packet capture in the client namespace, a pcap decoder, and a verdict classifier
- `host_state` probe with fixed read only views of sockets and routes
- Schema call recovery for a printed or missing diagnosis, decision D30
- `scripts/final-experiments.sh` and `scripts/final_score.py` for the ten scenario batch and oracle scoring
- 900 s timeout per model request

### Changed

- The `full` tool set became the default for `tfi agent`

## [0.1.0]

### Added

- Docker lab with client, resolver, and web containers on an internal network
- Probe layer for `dig`, `ping`, and `curl` with the lab allowlist
- Agent loop on Ollama with structured tool calls, decision D13
- Agent Skill v0.1
- `scripts/m1-demo.sh` and `scripts/m2-experiments.sh`
