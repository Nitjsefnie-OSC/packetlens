# PacketLens roadmap

PacketLens is a packet analyzer in modern C++. The goal is a small, reliable tool that
understands mobile network traffic and produces reports for people and scripts.

The plan has 10 steps. Each one ends with a release. Times assume 5–7 hours a week and
are estimates, not deadlines.

| Step | Version | Result | Weeks |
| ---: | --- | --- | ---: |
| 1 | 0.2 | Known bugs fixed, main loop tested | 2 |
| 2 | 0.3 | Shortened captures decode correctly | 2 |
| 3 | 0.4 | Text and JSON reports | 2 |
| 4 | 0.5 | VLAN and IPv6 | 1 |
| 5 | 0.6 | User traffic visible inside GTP-U tunnels | 3 |
| 6 | 0.7 | Many files analyzed in parallel | 3 |
| 7 | **1.0** | Stable, documented release | 1 |
| 8 | 1.1 | SCTP, the transport for mobile signalling | 2 |
| 9 | 1.2 | Filters | 2 |
| 10 | 1.3 | PCAPNG files and report comparison | 3 |

Steps 1–7 lead to 1.0 and should be done in order. Steps 8–10 can be done in any order.

## Step 1: Solid base (0.2)

**Goal:** fix the known bugs and make the main loop testable.

- [x] Test the program end to end (#2).
- [x] Build shared code once as `packetlens_core` (#3).
- [x] Move the packet loop into `process()` (#4).
- [x] Exit with an error when writing output fails (#5).
- [x] Do not capture packets from other interfaces before `bind` (#6).
- [x] Use the TCP constant in the TCP header length check (#7).

**Done when** these issues are closed and 0.2 is tagged.

## Step 2: Honest decoder (0.3)

**Goal:** decode as much as the captured bytes allow, and say why decoding stopped.

- [x] Hold TCP or UDP in one `std::variant` instead of two optionals (#20).
- [x] Keep the original packet length in `RawFrame` (#19).
- [x] Report the result: complete, truncated, malformed, unsupported or later fragment (#21).
- [x] Decode the available headers of a shortened packet (#22).
- [x] Show the result in the text output (#23).
- [x] Switch to C++20 and use `std::span`, in a separate pull request (#24).

**Done when** a capture made with `tcpdump -s 96` shows addresses and ports.

## Step 3: Reports (0.4)

**Goal:** summarize a capture for people and scripts.

- [x] Count packets, bytes, protocols and decode results (#48).
- [x] Add `--summary` with the top 10 flows by bytes.
- [ ] Add `--summary --json` with a `schema_version` field.
- [x] Stop cleanly on Ctrl+C and print the summary, even on an idle interface.

**Done when** text and JSON show the same numbers.

## Step 4: VLAN and IPv6 (0.5)

**Goal:** read the headers that appear below GTP-U in real networks.

- [ ] Decode one or two VLAN tags.
- [ ] Decode the fixed IPv6 header, and TCP/UDP directly after it.
- [ ] Report IPv6 extension headers as unsupported.

**Done when** TCP over IPv6 inside a VLAN shows its addresses and ports.

## Step 5: GTP-U (0.6)

**Goal:** show user traffic carried inside mobile network tunnels.

- [ ] Decode GTP-U on UDP port 2152: message type, tunnel ID (TEID) and optional fields.
- [ ] Skip extension headers safely.
- [ ] Decode the inner IP packet with the same code as the outer one. Limit the depth.
- [ ] Add packets and bytes per TEID to the report.
- [x] Fuzz the decoder and the PCAP reader with libFuzzer (#45).

**Done when** one line shows the outer addresses, the TEID and the inner addresses, and
ten minutes of fuzzing finds no crash.

## Step 6: Parallel files (0.7)

**Goal:** analyze many capture files faster by using several CPU cores.

```sh
packetlens --summary --jobs 4 a.pcap b.pcap c.pcap
```

- [ ] Accept several files. One broken file must not stop the rest.
- [ ] Add a thread pool with `std::jthread`. Each worker owns its source and statistics.
- [ ] Stop all workers on Ctrl+C with `std::stop_token`.
- [ ] Run ThreadSanitizer in CI.
- [ ] Measure 1, 2 and 4 workers on files with millions of packets.

**Done when** reports are identical for any number of workers.

## Step 7: Stable release (1.0)

**Goal:** publish a version that others can rely on.

- [x] Build with GCC and Clang in CI (#30).
- [ ] Document every option, the JSON fields and the limitations.
- [ ] Add a GTP-U example and the measurements to the README.
- [ ] Attach a Linux binary to the GitHub release.

**Done when** someone new can install it and read a capture using only the README.

## Step 8: SCTP (1.1)

**Goal:** see the signalling traffic between base stations and the core network.

- [ ] Decode the SCTP header and its list of chunks.
- [ ] Show the stream, sequence number and payload protocol of DATA chunks.
- [ ] Name common payload protocols, such as NGAP, S1AP and Diameter.
- [ ] Add SCTP to the report and to fuzzing.

The messages inside, such as NGAP, are not decoded in this step.

**Done when** a capture with several chunks in one packet lists each chunk.

## Step 9: Filters (1.2)

**Goal:** show only the packets that matter.

```sh
packetlens --read a.pcap --filter "udp and port 2152"
```

- [ ] Support protocol, `host`, `port` and `teid`, joined with `and`.
- [ ] Explain clearly what is wrong with an invalid filter.
- [ ] Apply filters to both packet output and reports.
- [ ] Define whether `--count` counts all packets or only matching ones.

**Done when** the same filter selects the same packets in both modes.

## Step 10: PCAPNG and comparison (1.3)

**Goal:** open files saved by Wireshark and see what changed between two captures.

- [ ] Read the PCAPNG blocks needed for Ethernet packets, and skip the others.
- [ ] Detect the file format automatically.
- [ ] Add `--compare a.pcap b.pcap`, showing the difference for each number.
- [ ] Fuzz the PCAPNG reader.

**Done when** the same traffic saved as PCAP and PCAPNG compares with no differences.

## Ideas after step 10

- Decode NGAP or Diameter messages
- Live capture from several interfaces
- TCP stream reassembly
- Packages for Linux distributions

## Not planned

- **Interactive console:** command-line options and JSON work better in scripts.
- **Replacing Wireshark:** a few protocols done well are enough.

## Rules

- Create GitHub issues for the next step only, when the current one is almost done.
- Use synthetic or public captures. Never use captures that contain real subscriber data.
