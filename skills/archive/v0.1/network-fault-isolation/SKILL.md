---
name: network-fault-isolation
description: Isolates the root cause of a failed web service check in the TFI Docker lab. Use for a lab client unable to reach a service under tfi.test, or to confirm a working service. Runs dig, ping, and curl from the client in dependency order, matches the first symptom to a table of faults with a shared first symptom, names the discriminating probe for the remaining candidates, and submits one label with cited probe IDs.
license: MIT
compatibility: Requires the TFI lab from the traceable-fault-isolation repository and the tfi probe layer. Targets names under tfi.test and IPv4 addresses in 10.77.0.0/16 only.
metadata:
  version: "0.1"
  project: traceable-fault-isolation
---

# Network fault isolation

## Goal

Decide whether the target service works from the client. If the service fails, name the single root cause from the labels in the decision table. Every claim in the answer cites a probe ID from the current run.

## Boundary

Probe only names under `tfi.test` and IPv4 addresses in `10.77.0.0/16`. The probe layer rejects every other target before any command runs.

## Probes

| Probe | Layer | Question the probe answers |
|---|---|---|
| `dig` | DNS | Does the name resolve? Which server answered, and with which status? |
| `ping` | Network, L3 | Does the address answer ICMP echo? Which loss, TTL, or ICMP error comes back? |
| `curl` | Transport and application, L4 and L7 | Does TCP connect? How long does the connect take? Which HTTP status returns? |

Each result arrives as JSON with a probe ID such as `P01`, a one line summary, the parsed fields, and an excerpt of the raw output. A shell agent runs the same probes as `tfi probe <tool> <target> --json`.

## Procedure

Work in dependency order. Each step tests a layer the next step depends on.

1. Run `dig` on the target hostname for an A record.
2. Run `ping` on the address from the dig answer. If dig returned no answer, ping the server address from the dig result instead.
3. Run `curl` on the target URL.
4. Match the three results to a row of the decision table. If curl reports `connected` with HTTP 2xx or 3xx, the service works, so submit `NO_FAULT`.
5. Run the discriminating probe for the row if your tool list holds the probe. Repeat a probe only if a new result could change the candidate set.
6. Stop once one label remains, or once only a missing probe could separate the candidates. Then submit.

## Reading results

- dig `NOERROR` with an A record: resolution works. Use the returned address for ping.
- dig `NXDOMAIN`: the resolver answered, and the record does not exist.
- dig `no_response`: no DNS answer arrived. The error text reads timed out, connection refused, or network unreachable.
- ping `reply` with 0% loss: the host answers at L3. ICMP success proves nothing about TCP ports.
- ping `icmp_error` with `Destination Host Unreachable`: a router or the client found no host at the address. The `from` field names the reporting device.
- ping `no_reply` without an ICMP error: the packets disappeared without notice. Suspect a filter or a broken return path.
- ping `local_error` with `Network is unreachable`: the client holds no route toward the address.
- curl `refused`: the host sent a TCP reset within one round trip. The host is up, and no socket accepts connections on the port at the routable address.
- curl `connect_timeout`: the TCP handshake did not finish. A filter dropped the SYN, or the path broke.
- curl `transfer_timeout`: TCP connected, then the response stalled. Large packets fail on the path, or the server hangs.
- curl `host_unreachable` or `network_unreachable`: the client found no path to the address. Read the ping result for the same address.
- curl `dns_failure`: curl could not resolve the name. Read the dig result.
- ping fails while curl returns HTTP 200: a filter blocks ICMP only, and the service works.

## Decision table

| First symptom | Candidates | Discriminating probe |
|---|---|---|
| ping OK, curl refused within one round trip | `SVC_DOWN`, `SVC_WRONG_PORT`, `SVC_LOOPBACK_BIND` | `ss -ltn` on web |
| ping OK, curl stalls | `FW_DROP_443`, `MTU_BLACKHOLE` | curl timing, connect phase versus transfer phase; ping size sweep with DF set |
| name resolves, no connect | `DNS_STALE_RECORD`, `ROUTE_ASYMMETRY`, `FW_DROP_ALL` | ping error type, traceroute last hop, `ip route` on web |
| nothing resolves | `DNS_RESOLVER_DOWN`, `DNS_WRONG_RESOLVER`, `L3_CLIENT_NO_ROUTE` | dig server field, ping to the resolver address, `ip route` on client |

If dig, ping, and curl all return normal results, submit `NO_FAULT`.

## Evidence rule

- Submit a fault label only if cited probes rule out every other candidate in the row.
- If your tool list lacks the discriminating probe, submit `UNDETERMINED`. Name the remaining candidates and the missing probe in the rationale.
- Cite only probe IDs from the current run, and report each result as the probe reported the result.
- Do not infer a cause from a probe outside the current run.

## Confidence

Confidence states your probability of a correct label.

- 0.9 or higher: cited probes exclude every alternative.
- 0.5 to 0.8: one alternative remains plausible.
- Below 0.5: several candidates remain, so prefer `UNDETERMINED`.

For `UNDETERMINED`, confidence states your probability of a justified abstention, i.e., the probes so far cannot single out one fault.

## Submit

Call `submit_diagnosis` once with the following fields:

- `label`: one fault label from the decision table, `NO_FAULT`, or `UNDETERMINED`
- `confidence`: a number from 0 to 1
- `evidence`: the probe IDs behind the label, e.g. `["P01", "P03"]`
- `rationale`: two to four sentences tying each cited probe to the label
