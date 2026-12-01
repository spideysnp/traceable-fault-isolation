---
name: network-fault-isolation
description: Isolates the root cause of a failed web service check in the TFI Docker lab. Use for a lab client unable to reach a service under tfi.test, or to confirm a working service. Runs dig, ping, and curl from the client in dependency order, reads packet evidence with the wire probe and server state with host_state, matches the evidence to a fault signature, and submits one label with cited probe IDs.
license: MIT
compatibility: Requires the TFI lab from the traceable-fault-isolation repository, the tfi probe layer, and the tfi-lab/injector image for the wire probe. Targets names under tfi.test and IPv4 addresses in 10.77.0.0/16 only.
metadata:
  version: "1.0"
  project: traceable-fault-isolation
---

# Network fault isolation

## Goal

Decide whether the target service works from the client. If the service fails, name the single root cause from the signature table. Submit `UNDETERMINED` for evidence outside every row. Every claim cites a probe ID from the current run.

## Lab facts

- The lab resolver is `10.77.2.53`. A DNS query sent to any other address means the client uses the wrong resolver.
- Client, resolver, and web share the subnet `10.77.2.0/24` with no router. Every exchange needs an ARP reply from the peer first.
- Probes accept only names under `tfi.test` and IPv4 addresses in `10.77.0.0/16`.

## Tools

| Tool | Layer | Question the tool answers |
|---|---|---|
| `dig` | DNS | Does the name resolve? Which server answered, with which status? |
| `ping` | L3 | Does the address answer ICMP echo? |
| `curl` | L4, L7 | Does TCP connect? Which HTTP status returns? |
| `wire` | L2 to L7 | Which packets crossed the client interface during one fetch: the DNS server and outcome, the ARP result, and the answer to the SYN? |
| `host_state` | Host | Which sockets listen on `web` or `client`, and which routes exist? No view shows firewall rules. The `127.0.0.11` socket belongs to Docker DNS, not to a lab service. |

## Procedure

1. Run `dig` on the target hostname.
2. Run `ping` on the address from the dig answer, or on `10.77.2.53` if dig failed.
3. Run `curl` on the target URL. HTTP 2xx or 3xx means the service works: submit `NO_FAULT`.
4. After any failure, run `wire` on the target URL. The wire verdict selects a row below.
5. Run the confirming probe of the row, then submit.

Repeat a probe only if a new result could change the label.

## Reading results

- curl `refused`: a TCP RST answered the SYN, so the host stack runs. A port without a listening socket and a firewall reject with a forged RST send identical packets.
- curl `host_unreachable` with No route to host: three events share the error text. No ARP reply for the address after about 3 s, an ICMP host unreachable, and an ICMP administratively prohibited reject within a few ms. Only `wire` separates the three.
- curl or ping `Network is unreachable`: the client holds no route, and no packet leaves the client.
- curl `connect_timeout`: the SYN got no answer.
- ping `no_reply`: ping waits 2 s per reply, and ARP needs about 3 s to fail. A dead address and a filter both look like silent loss in ping.
- dig `no_response` with connection refused: the server address sent ICMP port unreachable, so no DNS service runs there. With timed out: the server stayed silent.
- A ping failure beside curl HTTP 200 means a filter blocks ICMP only, and the service works.

## Signature table

| Evidence | Label | Confirming probe and rule |
|---|---|---|
| curl HTTP 2xx or 3xx | `NO_FAULT` | none |
| wire `nothing_sent`, Network is unreachable | `L3_CLIENT_NO_ROUTE` | `host_state` client routes shows no route to web or to the resolver |
| wire DNS query to a server other than `10.77.2.53` | `DNS_WRONG_RESOLVER` | wire `server_is_lab_resolver` reads false |
| wire `dns_no_response` from `10.77.2.53` | `DNS_RESOLVER_DOWN` | ping `10.77.2.53`; a reply shows the host up and the DNS service silent |
| dig NOERROR with an address, wire `arp_unanswered` for the address | `DNS_STALE_RECORD` | none: no host owns the address on the subnet, and ARP runs below every IP filter |
| wire `tcp_no_answer`, ping gets no reply, ARP resolved or cached | `FW_DROP_ALL` or `ROUTE_ASYMMETRY` | `host_state` web routes: a route back to `10.77.2.10` rules out `ROUTE_ASYMMETRY`, so submit `FW_DROP_ALL` |
| wire `tcp_no_answer` on port 443, ping replies | `FW_DROP_443` | none |
| wire `tcp_open_no_http`, curl `transfer_timeout` | `MTU_BLACKHOLE` | no tool sends large DF packets: submit `UNDETERMINED` and name the missing probe |
| wire `tcp_reset` | `SVC_DOWN`, `SVC_WRONG_PORT`, `SVC_LOOPBACK_BIND` | `host_state` web sockets: `none` and no entry in `other_service_listeners` gives `SVC_DOWN`; `none` with an entry there gives `SVC_WRONG_PORT`; `loopback_only` gives `SVC_LOOPBACK_BIND`; `all_addresses` means a filter forged the RST, so submit `UNDETERMINED` |
| wire `tcp_icmp_reject` | none | a filter or router rejects the connection, and no label covers a reject: submit `UNDETERMINED` with the ICMP type, code, and reporting address |
| wire `tcp_no_answer` on port 80, ping replies | none | a filter drops the service port only, and no label covers port 80: submit `UNDETERMINED` |

## Evidence rule

- Submit a fault label only if cited probes rule out every other label in the row.
- Submit `UNDETERMINED` if the evidence matches no row, or if the confirming probe failed or did not run. Name the candidates and the missing probe in the rationale.
- Cite only probe IDs from the current run, and report each result as the probe reported the result.
- Decide the label first. The label in `submit_diagnosis` must match the conclusion of your reasoning.

## Confidence

Confidence states your probability of a correct label.

- 0.9 or higher: the confirming probe of the row is cited and agrees.
- 0.6 or lower: the label rests on the first symptom alone.
- For `UNDETERMINED`, confidence states your probability of a justified abstention.

## Submit

Call `submit_diagnosis` once through the tool interface with the following fields:

- `label`: one label from the signature table, `NO_FAULT`, or `UNDETERMINED`
- `confidence`: a number from 0 to 1
- `evidence`: the probe IDs behind the label, e.g. `["P01", "P04", "P05"]`
- `rationale`: two to four sentences tying each cited probe to the label
