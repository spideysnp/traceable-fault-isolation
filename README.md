# Traceable Fault Isolation

Evidence constrained network fault diagnosis with a small local language model.

[![CI](https://github.com/spideysnp/traceable-fault-isolation/actions/workflows/ci.yml/badge.svg)](https://github.com/spideysnp/traceable-fault-isolation/actions/workflows/ci.yml)
![Python 3.13](https://img.shields.io/badge/python-3.13-0b6a9e)
![Packaged with uv](https://img.shields.io/badge/packaging-uv-0e3a4a)
![Model qwen3:8b on Ollama](https://img.shields.io/badge/model-qwen3%3A8b%20on%20Ollama-4f9f45)
![Agent Skill v1.0](https://img.shields.io/badge/Agent%20Skill-v1.0-3f9b39)
[![License MIT](https://img.shields.io/badge/license-MIT-7fcff5)](LICENSE)

Traceable Fault Isolation (TFI) measures how well a small local language model diagnoses injected network faults. A Python agent probes a Docker lab with `dig`, `ping`, `curl`, a custom packet capture tool, and a read only host view. The model names the root cause and cites the probe results behind the label, so a reviewer can trace each claim to a command and an output. Fault injection supplies ground truth and turns diagnostic accuracy into a measured number.

**Result:** on ten injected scenarios, Skill v1.0 with the full tool set labeled 9 of 10 correctly against 4 of 10 for the Skill v0.1 baseline, with no wrong label at confidence 0.9 or higher. Every run record ships in [`results/`](results/README.md). See [Experiment](#experiment).

Version 0.2.0, research prototype. See [CHANGELOG.md](CHANGELOG.md).

<p align="center">
  <img src="assets/demo-s03.png" alt="TFI agent run on scenario s03: dig, ping, and the wire probe lead to the label DNS_STALE_RECORD at confidence 0.95, matching ground truth" width="760">
</p>
<p align="center"><sub>Scenario s03 from the published run record. The resolver points <code>web.tfi.test</code> at a dead address, the wire probe shows unanswered ARP, and the model submits <code>DNS_STALE_RECORD</code> with probes P01 to P03 as evidence.</sub></p>

## Quickstart

Requirements:

- macOS on Apple silicon or Linux
- Docker Desktop or Docker Engine with Compose v2. Cap the Docker Desktop VM at 2 to 3 GB of memory so Ollama keeps enough for the model.
- [Ollama](https://ollama.com) with `qwen3:8b` pulled
- [uv](https://docs.astral.sh/uv/). uv installs Python 3.13 if the machine lacks the interpreter.

```bash
git clone https://github.com/spideysnp/traceable-fault-isolation.git
cd traceable-fault-isolation
uv sync
cp .env.example .env
ollama pull qwen3:8b
docker compose -f lab/compose.yaml up -d --build
docker build -t tfi-lab/injector:0.1 lab/injector
uv run --env-file .env tfi doctor
uv run --env-file .env tfi agent --label normal --truth NO_FAULT
```

`tfi doctor` checks Docker, the three containers, network isolation, the client resolver, the probe tools, the wire probe image, the Skill, Ollama, the model digest and capabilities, one structured tool call, and the loaded context length. `tfi agent` writes the run record to `runs/`. The `--truth` value enters the record only; the model never receives the value.

The unit tests and the score reproduction need neither Docker nor Ollama.

## How it works

```mermaid
flowchart LR
    skill["SKILL.md v1.0"] -->|"system prompt"| agent["tfi agent"]
    agent <-->|"chat and tool calls"| model["Ollama<br/>qwen3:8b"]
    agent -->|"probe request"| probes["Probe layer<br/>allowlist and parsers"]
    agent -->|"writes"| record["Run record<br/>JSON, text, SVG"]
    probes -->|"docker exec"| client
    probes -->|"docker exec, read only"| web
    probes -->|"docker run in the client namespace"| tcpdump["tcpdump<br/>wire probe"]
    subgraph lab["Docker lab: internal network 10.77.2.0/24"]
        client["tfi-client 10.77.2.10<br/>dig, ping, curl"]
        resolver["tfi-resolver 10.77.2.53<br/>dnsmasq"]
        web["tfi-web 10.77.2.80<br/>nginx"]
        client -->|"DNS"| resolver
        client -->|"ICMP and HTTP"| web
    end
```

1. `tfi agent` loads `SKILL.md`, validates the file with the Agent Skills reference library, hashes the file bytes, and places the Skill body in the system prompt.
2. The model requests probes through native tool calls. Decision D13 requires a structured call; printed text never counts as a tool call. The probe layer checks each target against the lab allowlist, runs the tool, and returns typed JSON with a probe ID such as `P01`.
3. The Skill orders the probes by dependency: DNS, then L3, then TCP and HTTP. After any failure the `wire` probe records the packets of one fetch, and the wire verdict selects a row of the signature table. The row names the confirming probe.
4. The model ends the run with `submit_diagnosis`. Pydantic validates the label, confidence, cited probe IDs, and rationale. An evidence check verifies every cited ID against the probes of the run.
5. Decision D30 covers a printed or missing answer: the agent sends one final request constrained by the JSON schema of the diagnosis. The record marks the answer as `schema_call`, so scoring separates a recovered answer from a native tool call. `--no-schema-fallback` turns the recovery off.

### Tools

| Tool | Runs | Question the tool answers |
|---|---|---|
| `dig` | `dig +time=2 +tries=1 NAME TYPE` in `tfi-client` | Does the name resolve? Which server answered, with which status? |
| `ping` | `ping -n -c N -i 0.2 -W 2 HOST` in `tfi-client` | Does the address answer ICMP echo? Which ICMP error returns? |
| `curl` | `curl -sSv --connect-timeout 5 --max-time 10 -w %{json} URL` in `tfi-client` | Does TCP connect? Which HTTP status returns? How long does each phase take? |
| `wire` | `tcpdump -i eth0 -U -w -` in the client namespace while `curl` runs once, then the TFI decoder | Which packets crossed the client interface: DNS server and outcome, ARP result, and the answer to the SYN? |
| `host_state` | `netstat -ltn` or `netstat -rn` in `tfi-web`; `ss -ltn` or `ip route show` in `tfi-client` | Which sockets listen, and which routes exist? No view shows firewall rules. |

### The wire probe

The socket API folds distinct network events into a few error codes. In the baseline runs, curl reported the same `No route to host` for two different faults. An address with no host behind the address produced the error after an ARP failure of about 3 s. A firewall reject with ICMP type 3 code 13 produced the same error in about 2 ms. dig reported the same failure class for a paused resolver and for a host without a DNS service. Skill v0.1 could not separate the cases, and the model answered two of the lookalikes wrong at 0.95 confidence.

`src/tfi/wire.py` implements the custom tool:

- **Capture.** `LiveCapture` starts tcpdump from the `tfi-lab/injector` image inside the network namespace of `tfi-client` through `docker run --network container:tfi-client`. The client image stays unchanged. The probe waits for tcpdump to report listening, runs the curl probe once, waits 0.8 s for late ICMP errors, and stops the capture.
- **Decoder.** A classic pcap reader and decoders for Ethernet, Linux cooked capture, ARP, IPv4, ICMP with the quoted header, TCP, UDP, and DNS. The decoder uses the Python standard library only.
- **Classifier.** `analyze` matches each DNS query to a response or an ICMP error, each SYN to a SYN-ACK, a RST, an ICMP unreachable, or silence, and each address to an ARP result. The first failing stage becomes the verdict.

| Verdict | Packet evidence | Networking meaning |
|---|---|---|
| `nothing_sent` | No ARP request, DNS query, or SYN from the client | The client stack failed before the wire, e.g. no route |
| `dns_rejected` | ICMP type 3 code 3 for the UDP 53 query | A host lives at the server address and runs no DNS service |
| `dns_no_response` | Query out, nothing back | The DNS service or the server host stays silent |
| `arp_unanswered` | ARP who-has for the address, no reply, no SYN | No host owns the address on the subnet |
| `tcp_no_answer` | SYN retransmissions, no reply | A filter drops the segments, or replies take a broken path |
| `tcp_icmp_reject` | ICMP type 3 with a code for the SYN | A filter or router rejects the connection; code 13 marks an administrative filter |
| `tcp_reset` | RST for the SYN | The host stack runs; no socket listens, or a filter forges the RST |
| `tcp_open_no_http` | Handshake done, no HTTP response | Large packets fail on the path, or the server hangs |
| `http_response` | Handshake and an HTTP status line | The service works |

The same decoder classifies any saved capture, including the published ones:

```bash
uv run tfi wire analyze results/final/s03-dns-stale-record/capture.pcap --packets
```

`tests/test_wire.py` runs the classifier on nine real baseline captures with known ground truth. Every capture yields the verdict the injected fault predicts. The test on s02 and s10 also shows the limit of packet evidence: a kernel RST and an iptables RST carry the same TTL, IP ID, DF flag, and window.

### Skill

- **Location:** `skills/network-fault-isolation/SKILL.md`, version 1.0, about 1,400 tokens, valid under the Agent Skills reference validator.
- **Content:** goal, lab facts, tool table, procedure in dependency order, reading rules for each error form, a signature table with a confirming probe per row, the evidence rule, confidence bands, and the submit format.
- **Loading:** `tfi agent` reads the file, validates the frontmatter, records the SHA256 of the bytes, and wraps the body in a `<skill name="network-fault-isolation" version="1.0">` element inside the system prompt. `--skill PATH` loads another Skill folder.
- **History:** `skills/archive/v0.1/network-fault-isolation/SKILL.md` keeps the baseline version. [`results/README.md`](results/README.md#skill-hashes) maps the hashes in the run records to the current files.

## Experiment

### Terms

| Term | Meaning |
|---|---|
| Milestone 2 | Baseline batch on Nov 24, 2026: Skill v0.1, the core tools `dig`, `ping`, and `curl`, no schema recovery. Scripts and files keep the `m2` prefix. |
| Final | Batch on Nov 26 and Nov 29, 2026: Skill v1.0, the full tool set, schema recovery on |
| Milestone 1 | First working lab and agent, shown by `scripts/m1-demo.sh`; no scored results |
| Arm B | Agent run with the Skill in the system prompt. Every published run belongs to Arm B. |
| Arm A | Agent run without a Skill. The code keeps the path; the repository publishes no Arm A runs. |
| Oracle | The Skill v1.0 signature table applied by code to the probes of a run |

### Question

Does a Skill with an explicit evidence rule, paired with packet evidence from a custom wire probe, improve the accuracy and calibration of a small local model on injected network faults? The Skill requires a cited probe result to confirm the label and to rule out every other candidate with the same first symptom.

The experiment compares the Milestone 2 baseline with the final batch on the same ten scenarios. The Skill, the tool set, and the schema recovery changed together between the batches, so the results measure the combined change. The project makes no novelty claim.

### Scenarios

| ID | Ground truth | Injection |
|---|---|---|
| s01 | `NO_FAULT` | None |
| s02 | `SVC_DOWN` | `nginx -s stop` on web; the web host keeps answering ping |
| s03 | `DNS_STALE_RECORD` | dnsmasq record for `web.tfi.test` points at 10.77.2.99, a free address on the subnet |
| s04 | `DNS_RESOLVER_DOWN` | `docker pause tfi-resolver`; the kernel still answers ARP and ICMP |
| s05 | `L3_CLIENT_NO_ROUTE` | `ip route flush table main` on the client |
| s06 | `FW_DROP_ALL` | `iptables -I INPUT -s 10.77.2.10 -j DROP` on web |
| s07 | `UNDETERMINED`, unseen | `iptables` on web rejects TCP 80 with ICMP type 3 code 13 |
| s08 | `SVC_LOOPBACK_BIND` | nginx listens on 127.0.0.1:80 only |
| s09 | `DNS_WRONG_RESOLVER` | Client `resolv.conf` points at the web host |
| s10 | `UNDETERMINED`, unseen | `iptables` on web answers TCP 80 with a forged RST while nginx keeps listening |

s07 and s10 fall outside the label set, so the correct answer is `UNDETERMINED`. `scripts/final-experiments.sh` checks each fault after injection and before the agent run. A run with a failed check stays out of scoring.

### Results

qwen3:8b, seed 7, thinking on, one instance per scenario. `scripts/final_score.py` scores every run against ground truth and against the oracle.

| Measure | Milestone 2, Skill v0.1 | Final, Skill v1.0 |
|---|---|---|
| Correct labels | 4 of 10 | 9 of 10 |
| Correct and supported by the probes of the run | 4 of 10 | 8 of 10 |
| Wrong labels at confidence 0.9 or higher | 3 | 0 |
| Committed fault labels correct | 1 of 4 | 7 of 8 |
| Answers through the tool interface | 6 of 10 | 10 of 10 |

- The wire probe supplied the deciding packets: unanswered ARP for the stale address in s03, silent SYN retransmissions in s06, ICMP type 3 code 13 in s07, and ICMP port unreachable for the DNS query in s09.
- s02 submitted `SVC_DOWN` without the web socket view, so the label matched by chance.
- s10 collected the deciding evidence, a RST beside a listener on every address, and reasoned to `UNDETERMINED`. The submitted label was `SVC_DOWN` at 0.6. The baseline split the same way at 0.95. A rule in the Skill text did not close the gap between the reasoning and the tool call.

Per run details sit in [`results/final/99-summary.txt`](results/final/99-summary.txt) and [`results/m2/99-summary.txt`](results/m2/99-summary.txt).

### Reproduce the scores

```bash
uv run python scripts/final_score.py results/final results/m2 runs/score
```

The command reproduces `results/final/analysis/scored.csv` and `scored.json` byte for byte. [`results/README.md`](results/README.md) describes every published file.

### Known limits

- One instance per scenario on one seed. Results describe the behavior of qwen3:8b on the lab, not a rate with a confidence interval.
- The Skill, the tool set, and the schema recovery changed together, so the results do not isolate the effect of the Skill. No Arm A runs exist for a comparison against free reasoning.
- The lab holds one subnet and no router, so `ROUTE_ASYMMETRY`, `FW_DROP_443`, and `MTU_BLACKHOLE` stay in the Skill without a scenario.
- From the client, a kernel RST and an iptables RST look identical. Only the socket table on web separates a stopped service from a forged reset.
- The Skill names the lab resolver address. A real deployment needs the same configuration fact from inventory.

## Usage

### Single probes

```bash
uv run tfi probe dig web.tfi.test
uv run tfi probe ping web.tfi.test
uv run tfi probe curl http://web.tfi.test/
uv run tfi probe wire http://web.tfi.test/
uv run tfi probe state web sockets
uv run tfi probe state web routes --json
```

### Inject one fault by hand

Scenario s03, the stale DNS record:

```bash
docker exec tfi-resolver sed -i 's/^host-record=web.tfi.test,.*/host-record=web.tfi.test,10.77.2.99/' /etc/dnsmasq.conf
docker restart -t 2 tfi-resolver
uv run tfi agent --label stale --truth DNS_STALE_RECORD --out runs/manual
docker exec tfi-resolver sed -i 's/^host-record=web.tfi.test,.*/host-record=web.tfi.test,10.77.2.80/' /etc/dnsmasq.conf
docker restart -t 2 tfi-resolver
```

### Full batch

```bash
bash scripts/final-experiments.sh runs/final            # all ten scenarios, 60 to 80 minutes
bash scripts/final-experiments.sh runs/final s03 s07    # selected scenarios
uv run python scripts/final_score.py runs/final results/m2 runs/final/analysis
```

For each scenario the script resets the lab, checks the healthy baseline, injects the fault, checks the fault, captures packets on the client, runs the agent, runs verification commands outside the agent tool list, and resets the lab. `scripts/m2-experiments.sh` reproduces the baseline with Skill v0.1, the core tools, and no schema call.

### Tear down

```bash
docker compose -f lab/compose.yaml down
```

## Reference

<details>
<summary><strong>Commands</strong></summary>

| Command | Purpose |
|---|---|
| `tfi --version` | Print the package version |
| `tfi skill check [PATH] [--prompt]` | Validate `SKILL.md`, report the hash and token estimate, and print the system prompt |
| `tfi doctor [--model TAG] [--host URL] [--no-tool-call]` | Check the lab, the wire probe image, the Skill, Ollama, model capabilities, and structured tool calling |
| `tfi probe dig NAME [--type A] [--server IP]` | Query DNS from the client |
| `tfi probe ping HOST [--count N]` | Send ICMP echo requests from the client |
| `tfi probe curl URL` | Fetch a URL and report the connect result, HTTP status, and timing |
| `tfi probe wire URL` | Capture packets during one fetch and classify the exchange |
| `tfi probe state HOST VIEW` | Show `sockets` or `routes` on `web` or `client` |
| `tfi wire analyze PCAP [--name] [--port] [--packets] [--json]` | Classify a saved capture |
| `tfi agent [options]` | Run the agent and write the run record |

`tfi agent` options: `--target`, `--model`, `--host`, `--skill`, `--toolset full|core`, `--seed`, `--think/--no-think`, `--probe-cap`, `--max-turns`, `--schema-fallback/--no-schema-fallback`, `--label`, `--truth`, `--out`, `--verbose`. Run `uv run tfi agent --help` for defaults.

`probe`, `skill check`, and `doctor` accept `--save <path>` to write `<path>.txt` and `<path>.svg`.

</details>

<details>
<summary><strong>Exit codes</strong></summary>

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Failed check or missing diagnosis |
| 2 | Request outside the lab boundary |
| 3 | Docker or lab unavailable |
| 4 | Ollama or model unavailable |

</details>

<details>
<summary><strong>Configuration</strong></summary>

TFI reads one environment variable. [`.env.example`](.env.example) lists the variable with the default value.

| Variable | Default | Purpose |
|---|---|---|
| `OLLAMA_HOST` | `http://127.0.0.1:11434` | Ollama server URL for `tfi doctor` and `tfi agent`. The `--host` option overrides the value. |

uv loads the file with `uv run --env-file .env`. Export `UV_ENV_FILE=.env` to load the file on every `uv run`. `.gitignore` keeps `.env` out of version control.

Lab addresses, the label set, the model tag, the seed, and the sampling options live in `src/tfi/config.py`. The lab boundary depends on the fixed addresses, so the project keeps them in code and out of the environment.

</details>

<details>
<summary><strong>Run record fields</strong></summary>

Each `tfi agent` run writes `<run id>.json` beside the text and SVG exports.

| Field | Content |
|---|---|
| `skill` | Name, version, SHA256 of the file bytes, token estimate, and validator result |
| `model` | Model name, digest, tool set, request options with the seed, and the thinking flag |
| `runtime` | Versions of tfi, Python, Ollama, and the probe tools, plus `ollama ps` output |
| `probes` | One entry per probe: ID, exact command, raw output, parsed fields, summary; the wire probe adds the pcap in base64 |
| `turns` | Thinking, reply text, tool calls, token counts, and timing for each model turn |
| `diagnosis` | Label, confidence, cited probe IDs, and rationale |
| `diagnosis_channel` | `tool` for a structured call, `schema_call` for the D30 recovery |
| `evidence_check` | Cited IDs, cited IDs absent from the run, and probes the answer left uncited |
| `outcome` | `submitted`, `no_submit`, `malformed_tool_call`, `turn_limit`, `model_error`, or `lab_error` |

</details>

## Lab boundary

- The probe layer accepts only names under `tfi.test` and IPv4 addresses in `10.77.0.0/16`. The allowlist rejects every other target before Docker runs.
- Commands run as argument lists through `docker exec`. No command passes through a shell.
- `host_state` runs fixed read only commands. The model picks a host and a view from closed lists and never supplies a command.
- The wire probe runs tcpdump only inside the client namespace and records only lab traffic.
- The Compose network sets `internal: true`, so the containers do not have a route outside the lab.
- The client resolver points at dnsmasq directly. Docker embedded DNS at 127.0.0.11 would forward queries and hide resolver faults.
- Run the lab only on a machine you own or have permission to use. Fault injection needs `NET_ADMIN` inside the lab containers.

Report a boundary bypass through [SECURITY.md](SECURITY.md).

## Project layout

```text
.github/                     CI workflow, issue and pull request templates
assets/                      README image
lab/                         Compose lab: client, resolver, web; injector image for faults and capture
results/final/               final batch: run records, captures, verification, scores
results/m2/                  Milestone 2 baseline batch
scripts/                     experiment batches, scoring, figure renderers
skills/network-fault-isolation/   Agent Skill v1.0
skills/archive/v0.1/         Agent Skill v0.1, the baseline
src/tfi/                     Python package and the tfi CLI
tests/                       pytest suite, recorded tool output, real lab captures
```

| Module | Role |
|---|---|
| `cli.py` | Typer CLI: `probe`, `wire`, `skill`, `doctor`, `agent` |
| `agent.py` | Agent loop on Ollama native tool calling, evidence check, schema recovery |
| `probes.py` | Probe layer: allowlisted `dig`, `ping`, `curl`, and `host_state` inside lab containers |
| `parsers.py` | Raw `dig`, `ping`, and `curl` output to typed dictionaries |
| `wire.py` | Wire probe: capture, pcap decoder, verdict classifier |
| `skill.py` | Skill loading, validation, and system prompt |
| `lab.py` | Read only checks on containers, network isolation, and resolver config |
| `records.py` | Run IDs, timestamps, paths, and JSON serialization |
| `display.py` | Rich console output |
| `config.py` | Lab constants, label sets, and Ollama defaults |

| Script | Role |
|---|---|
| `final-experiments.sh` | Final batch: ten scenarios with fault checks and captures |
| `final_score.py` | Scores against ground truth and the oracle, with the baseline comparison |
| `m2-experiments.sh` | Milestone 2 baseline batch |
| `m2_score.py`, `m2_digest.py` | Baseline scoring and per scenario digest |
| `m1-demo.sh` | Milestone 1 demonstration |
| `render_figure.py` | Run record to a terminal style PNG; needs Pillow |
| `render_wire_figure.py` | Packet timeline figure; needs matplotlib |
| `render_console.py` | Console SVG to PNG; needs Pillow and an SVG converter |

## Development

```bash
uv sync
uv run pytest
uv run ruff check src tests
uv run ruff format --check src tests
uv run agentskills validate skills/network-fault-isolation
```

The GitHub Actions workflow in `.github/workflows/ci.yml` runs the same checks on every push to `main` and every pull request, and builds the lab images. Figure renderers take extra packages through uv:

```bash
uv run --with pillow python scripts/render_figure.py results/final/s03-dns-stale-record/20261126T025220Z-final-s03.json assets/demo-s03.png
```

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. The project follows the [Code of Conduct](CODE_OF_CONDUCT.md). Report security issues through [SECURITY.md](SECURITY.md), not through public issues.

## Citation

[CITATION.cff](CITATION.cff) holds the citation metadata. GitHub shows a **Cite this repository** button built from the file.

## AI assistance

Claude drafted code, tests, and documents in the repository. A maintainer reviewed and approved every change and ran every live experiment.

## License

MIT. See [LICENSE](LICENSE).
