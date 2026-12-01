# Test fixtures

- `curl_*.json` and `curl_*.stderr`: real output from curl 8.5.0 on Ubuntu 24.04, captured against local test servers on 127.0.0.1. The capture used the probe layer flags (`-sSv -g -o /dev/null --noproxy * -w %{json}`) with a shorter timeout.
- `dig_*.txt` and `ping_*.txt`: output written in the documented BIND 9.20 and iputils formats.
- `dig_network_unreachable.txt`: dig output for a client without a route to the resolver, written in the BIND 9.20 format.
- `pcap/m2-sNN-*.pcap`: real captures from the Milestone 2 batch (Nov 24, 2026), written by tcpdump on the client interface (`-i eth0 -nn -U -s 256`) during each agent run. Each file holds every probe of the run: dig, ping, and curl. The ground truth of each capture comes from the injected fault; see the Scenarios table in the root README.
