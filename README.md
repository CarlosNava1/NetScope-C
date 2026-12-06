# NetScope-C

**A real-time network traffic analyzer written in C17.**

NetScope-C captures, parses and analyzes network traffic on Linux interfaces. It combines packet inspection, bidirectional flow tracking, traffic statistics, heuristic anomaly detection and a live terminal dashboard.

The project focuses on systems programming, network protocols, concurrency and low-level packet processing.

## Features

- **Live packet capture:** Ethernet frame capture using libpcap.
- **Packet parsing:** Ethernet, IPv4, ARP, TCP and UDP parsing.
- **Traffic statistics:** Packet counts, bytes, protocol distribution and IP-level statistics.
- **Top talkers:** Identification of the most active IP addresses.
- **Flow tracking:** Bidirectional TCP/UDP flow aggregation with packet and byte counters.
- **Concurrent processing:** Producer-consumer architecture using POSIX threads.
- **Thread-safe ring buffer:** Bounded packet queue with non-blocking insertion and drop tracking.
- **Anomaly detection:** Heuristic detection of port scans, IP scans, SYN floods and traffic spikes.
- **Terminal dashboard:** Live traffic metrics, active flows, recent alerts and traffic history using ncurses.
- **JSON reporting:** Export of capture statistics, top talkers, flows and anomaly alerts.
- **Automated tests:** Unit and integration tests using CTest.

## Architecture

NetScope-C uses a producer-consumer architecture:

```text
          Network Interface
                  |
                  v
           libpcap Capture
                  |
                  v
          Packet Ring Buffer
                  |
                  v
          Consumer Thread
                  |
          +-------+-------+
          |       |       |
          v       v       v
        Parser  Statistics Flow Tracking
          |       |       |
          +-------+-------+
                  |
                  v
          Anomaly Detection
                  |
          +-------+-------+
          |               |
          v               v
    Terminal Dashboard  JSON Report
```

## Project Structure

```text
NetScope-C/
├── include/
│   ├── anomaly.h
│   ├── capture.h
│   ├── dashboard.h
│   ├── flow.h
│   ├── json_export.h
│   ├── packet.h
│   ├── parser.h
│   ├── ring_buffer.h
│   └── statistics.h
├── src/
│   ├── anomaly.c
│   ├── capture.c
│   ├── dashboard.c
│   ├── flow.c
│   ├── json_export.c
│   ├── main.c
│   ├── parser.c
│   ├── ring_buffer.c
│   └── statistics.c
├── tests/
├── benchmarks/
├── docs/
├── scripts/
├── CMakeLists.txt
└── README.md
```

## Requirements

- Linux (also tested under WSL2 Ubuntu).
- GCC or another C17-compatible compiler.
- CMake 3.16 or newer.
- pthreads.
- libpcap development headers.
- ncurses development headers.

### Install dependencies on Ubuntu

```bash
sudo apt update

sudo apt install -y \
    build-essential \
    cmake \
    pkg-config \
    libpcap-dev \
    libncurses-dev
```

## Build

Clone the repository:

```bash
git clone https://github.com/CarlosNava1/NetScope-C.git
cd NetScope-C
```

Configure and compile:

```bash
cmake -S . -B build
cmake --build build -j"$(nproc)"
```

## Usage

Packet capture generally requires root privileges or appropriate packet-capture capabilities.

Start the live dashboard:

```bash
sudo ./build/netscope
```

Select a network interface:

```bash
sudo ./build/netscope --interface eth0
```

Run in classic CLI mode:

```bash
sudo ./build/netscope --interface eth0 --cli
```

Display help:

```bash
./build/netscope --help
```

Display version:

```bash
./build/netscope --version
```

Press `Q` in dashboard mode or `Ctrl+C` to stop the capture.

After capture, NetScope-C generates:

```text
netscope_report.json
```

The report contains capture counters, protocol statistics, top talkers, active flows and anomaly alerts.

## Anomaly Detection

The current heuristic detection engine includes:

| Detection | Description |
|---|---|
| Port scan | Detects multiple distinct destination ports from a source |
| IP scan | Detects multiple destination IP addresses from a source |
| SYN flood | Detects repeated TCP SYN packets without ACK |
| Traffic spike | Detects unusually high packet volume within a time window |

Detection thresholds are configurable in `include/anomaly.h`.

These detectors use fixed-window heuristics and should not be considered a replacement for a dedicated intrusion detection system.

## Testing

Build and execute the test suite:

```bash
ctest --test-dir build --output-on-failure
```

Current test coverage includes:

- Packet parsing.
- Bidirectional flow tracking.
- Ring buffer operations and concurrent producer-consumer behavior.
- Anomaly detection.
- End-to-end packet parsing and anomaly detection.
- JSON report generation.

## Technical Stack

- **Language:** C17
- **Packet capture:** libpcap
- **Concurrency:** POSIX threads
- **Terminal interface:** ncurses
- **Build system:** CMake
- **Testing:** CTest
- **Output:** JSON

## Current Limitations

- Ethernet and IPv4 are supported; IPv6 and VLAN parsing are not currently implemented.
- IPv4 checksum validation is not implemented.
- Anomaly detection is heuristic and uses configurable fixed thresholds.
- The application focuses on packet metadata and flow statistics rather than deep payload inspection.

## Version

**NetScope-C 1.0.0**

## Author

Carlos Navarro Juan

GitHub: [CarlosNava1](https://github.com/CarlosNava1)
