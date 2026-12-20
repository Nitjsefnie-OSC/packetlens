# PacketLens

A command-line packet sniffer for Linux, written in C++20. Captures traffic from
a network interface using raw sockets and prints Ethernet, IPv4, TCP, and UDP
header information.

## Features

- Live packet capture from a selected network interface.
- Classic PCAP 2.4 input with Ethernet frames.
- Ethernet II and IPv4 header decoding.
- TCP ports, flags, sequence numbers, options (mss, sackOK, wscale, ts), and UDP datagram lengths.
- ICMP echo, destination unreachable and time exceeded messages.
- Summary of a capture with the largest flows.
- Optional packet count limit.

The current version is `0.2.0`.

## Requirements

- Linux
- C++20 compiler
- CMake 3.19 or newer
- Git

Live capture requires root privileges or `CAP_NET_RAW`.

## Build

```sh
git clone --recurse-submodules https://github.com/ktrubilo9/packetlens.git
cd packetlens
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel
```

For an existing clone, fetch fmt and Catch2 with `git submodule update --init --recursive`.
To build without tests, add `-DBUILD_TESTING=OFF` to the CMake configuration command.

## Usage

Capture 10 packets from an interface:

```sh
sudo ./build/packetlens --interface eth0 --count 10
```

Replace `eth0` with your interface name. Omit `--count` to capture until interrupted
with Ctrl+C.

Read a capture file (no root privileges required):

```sh
./build/packetlens --read tests/fixtures/sample_udp.pcap
```

Output:

```text
22:13:20.000000 IP 192.0.2.1.40000 > 198.51.100.2.9000: UDP, length 17
22:13:20.100000 IP 192.0.2.1.40001 > 198.51.100.2.9000: UDP, length 17
22:13:20.200000 IP 192.0.2.1.40002 > 198.51.100.2.9000: UDP, length 17
```

Each line shows the UTC timestamp to microsecond precision, source and destination
IPv4 addresses and ports, protocol, and UDP payload length in bytes.

A TCP line shows the flags in square brackets: `F` FIN, `S` SYN, `R` RST, `P` PSH, `.` ACK
and `U` URG, or `[none]`:

```text
22:13:20.000000 IP 192.0.2.1.49153 > 198.51.100.2.443: TCP, flags [S.], seq 1, ack 2
```

A mark at the end of a line means that the packet was not fully decoded:

| Mark | Meaning |
| --- | --- |
| `[truncated]` | The capture stored only the first part of the packet |
| `[malformed]` | The packet has an impossible header field or length |
| `[later fragment]` | An IP fragment without the TCP or UDP header |

Show totals and the 10 largest flows instead of packets:

```sh
./build/packetlens --read tests/fixtures/sample_udp.pcap --summary
```

```text
Packets                        3
Original bytes               180
Captured bytes               180

Protocols
  UDP                          3

Decode results
  Complete                     3

Top flows by original bytes (3 of 3)
           Bytes         Packets  Flow
              60               1  UDP 192.0.2.1.40000 > 198.51.100.2.9000
              60               1  UDP 192.0.2.1.40001 > 198.51.100.2.9000
              60               1  UDP 192.0.2.1.40002 > 198.51.100.2.9000
```

A flow is one direction of a TCP or UDP connection, so a connection with replies has two.
Original bytes include those that a shortened capture did not store. A live capture needs
`--count`, because Ctrl+C ends the program before it can print the summary.

| Option | Description |
| --- | --- |
| `-i, --interface <name>` | Network interface to capture from |
| `-r, --read <file>` | Read Ethernet packets from a classic PCAP file |
| `-c, --count <number>` | Stop after N packets; 0 means unlimited |
| `-e, --ethernet` | Show source and destination MAC addresses after the timestamp |
| `-s, --summary` | Show totals and the top 10 flows instead of packets |
| `-h, --help` | Show help |
| `-V, --version` | Show version |

## Tests

Tests use Catch2 and synthetic packet data. No network access or root privileges
are required to run them.

```sh
ctest --test-dir build --output-on-failure
```

Run parser or decoder tests separately:

```sh
./build/tests/packetlens_tests '[cli]'
./build/tests/packetlens_tests '[decoder]'
```

GitHub Actions builds and runs the tests on Ubuntu with AddressSanitizer and
UndefinedBehaviorSanitizer.

## Limitations

- BPF filters, file/JSON output, and quiet/verbose modes are not implemented.
  Their reserved command-line options are rejected with an explicit error.
- IPv6 and ARP are identified but their headers are not decoded.
- Packets with VLAN tags are identified only by their EtherType. The headers after
  the tag are not decoded.
- Checksum validation and IP fragment reassembly are not supported.
- PCAPNG is not supported; captured PCAP frames are limited to 65,536 bytes.
