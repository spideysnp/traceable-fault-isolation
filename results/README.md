# Results

Run records and evidence from the two scored batches. Every number in the root README comes from the files in the folder.

| Folder | Batch | Skill | Tools | Dates |
|---|---|---|---|---|
| `m2/` | Milestone 2 baseline | v0.1 | `dig`, `ping`, `curl`; no schema recovery | Nov 24, 2026 |
| `final/` | Final | v1.0 | adds `wire` and `host_state`; schema recovery on | Nov 26 and Nov 29, 2026 |

Both batches ran `qwen3:8b` on Ollama with seed 7, thinking on, and one instance per scenario.

## Reproduce the scores

```bash
uv run python scripts/final_score.py results/final results/m2 runs/score
```

The command needs neither Docker nor Ollama and reproduces `final/analysis/scored.csv` and `final/analysis/scored.json` byte for byte.

## Layout

Each batch folder holds:

| File | Content |
|---|---|
| `manifest.tsv` | Scenario ID, folder, ground truth, run status, and description |
| `99-summary.txt` | One line per run: truth, label, confidence, probes, wall time, outcome, answer channel |
| `00-session*` | Console log of the batch session |
| `00-client-routes.txt` | Client routing table captured before the batch, used to restore routes |
| `01-skill-check.*`, `02-doctor.*` | Skill validation and environment checks before the batch |
| `analysis/` | Scores from `final_score.py`; final batch only |

Each scenario folder `sNN-<name>/` holds:

| File | Content |
|---|---|
| `<run id>.json` | Full run record: Skill hash, model, runtime, every probe with raw output, every model turn, diagnosis, evidence check, outcome |
| `<run id>.txt`, `<run id>.svg` | Console export of the run |
| `inject.txt` | Injection commands and the check that the fault took effect |
| `capture.pcap` | Packets on the client interface for the whole run |
| `capture.txt`, `capture-stats.txt` | Decoded capture and capture statistics |
| `verify.txt` | Verification commands outside the agent tool list |

## Notes on individual runs

- `m2/s01-no-fault/` holds two runs of the normal scenario.
- `m2/s08-svc-loopback-bind/attempt1-reload-failed/` holds the s08 baseline run. `inject.txt` inside records the injection attempt.
- `final/s09-dns-wrong-resolver/attempt1-model-hang/` holds the injection log of a first s09 attempt. A model request without a timeout hung after the host slept, and the batch stopped. The scored s09 run comes from the second session on Nov 29, after the 900 s request timeout went in. `00-session-20261126T000059Z-s01-to-s09-hang.log` covers the first session.

## Skill hashes

Run records store the SHA256 of the Skill file. Final records carry `c338a26251b6` and Milestone 2 records carry `1c0b76d91c5a`. Both hashes predate the removal of an `author` field from the Skill frontmatter. The current files hash to `444849d60a6c` for v1.0 and `e214b19bacbd` for v0.1. The Skill bodies the model reads stay byte identical.

## Edits before publication

Two edits went into the files before publication. Nothing else changed.

- Absolute paths of the original evidence folders now read `results/final` and `results/m2`.
- Model expiry timestamps in the `ollama ps` output moved from local time to UTC. Each value names the same instant.

Packet captures hold lab traffic only: addresses `10.77.2.10`, `10.77.2.53`, and `10.77.2.80`.
