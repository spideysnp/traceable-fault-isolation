# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.2.x | Yes |
| < 0.2 | No |

## Reporting a vulnerability

Report vulnerabilities through GitHub private vulnerability reporting: open the **Security** tab of the repository and select **Report a vulnerability**. Do not open a public issue for a security problem.

Include the `tfi --version` output, the platform, the Docker and Ollama versions, steps to reproduce, and the impact you observed. Remove personal data and traffic from outside the lab before you attach a run record or a capture.

The maintainers acknowledge a report, confirm the problem, and coordinate a fix before public disclosure.

## Scope

In scope:

- A probe target outside `tfi.test` or `10.77.0.0/16` that passes the allowlist
- Model output or probe arguments reaching a shell or an arbitrary command
- A `host_state` view that runs a command outside the fixed list
- Lab traffic leaving the internal Compose network
- A run record or capture holding data from outside the lab

Out of scope:

- Faults injected inside the lab by design, including the `NET_ADMIN` and `NET_RAW` capabilities of the lab containers
- Wrong diagnoses from the model. Open a regular issue for diagnosis quality.
- Vulnerabilities in Docker, Ollama, or the model itself. Report those upstream.
