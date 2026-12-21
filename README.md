
# NETSENTRY

### Distributed Network Threat Detection & Intelligence Platform

NETSENTRY is a production-oriented network security platform designed to collect, process, analyze, and monitor network telemetry across distributed environments.

It aims to help security teams identify suspicious network activity, detect potential threats, correlate related alerts, and investigate security incidents through a centralized interface.

**Project Status:** Early Development  
**Current Milestone:** Telemetry Ingestion API  
**Primary Language:** Python  
**Engineering Focus:** Backend Engineering, Network Security, Distributed Systems, and Machine Learning

---

## 1. Vision

Modern network environments generate enormous volumes of traffic. Identifying malicious behaviour requires more than inspecting individual packets.

NETSENTRY aims to build a distributed security monitoring pipeline capable of:

- Collecting network telemetry from monitored environments.
- Processing packets and aggregating network flows.
- Detecting suspicious traffic using rule-based and machine-learning techniques.
- Correlating related alerts into security incidents.
- Providing centralized visibility into network activity.
- Supporting scalable and observable infrastructure.

The long-term goal is to build a modular network threat detection platform rather than a standalone packet analyzer.

---

## 2. Core Architecture

The planned architecture consists of the following components:

```text
                 MONITORED NETWORKS
                         |
                         v
                 NETWORK SENSORS
                         |
                         v
                  INGESTION API
                         |
                         v
                  APACHE KAFKA
                         |
              +----------+----------+
              |                     |
              v                     v
        FLOW PROCESSOR       DETECTION ENGINE
              |                     |
              |              +------+------+
              |              |             |
              |              v             v
              |          RULE ENGINE    ML ENGINE
              |              |             |
              +--------------+-------------+
                             |
                             v
                    ALERT CORRELATION
                             |
                             v
                  INCIDENT MANAGEMENT
                             |
                    +--------+--------+
                    |                 |
                    v                 v
                POSTGRESQL        CLICKHOUSE
                    |                 |
                    +--------+--------+
                             |
                             v
                    SECURITY DASHBOARD
```

### Major Components

| Component | Responsibility |
|---|---|
| Network Sensors | Capture and extract network telemetry |
| Ingestion API | Receive and validate telemetry |
| Kafka | Distribute events between processing services |
| Flow Processor | Aggregate packets into network flows |
| Rule Engine | Detect known suspicious patterns |
| ML Engine | Identify anomalous network behaviour |
| Alert Correlation | Group related alerts |
| Incident Management | Track and manage security incidents |
| Dashboard | Centralized monitoring and investigation |

---

## 3. Technology Stack

| Area | Technology |
|---|---|
| Programming Language | Python |
| Packet Analysis | Scapy |
| Backend API | FastAPI |
| Event Streaming | Apache Kafka |
| Primary Database | PostgreSQL |
| Analytics Database | ClickHouse |
| Caching | Redis |
| Machine Learning | Scikit-learn, XGBoost |
| Frontend | React, TypeScript |
| Containerization | Docker |
| Monitoring | Prometheus, Grafana |
| Testing | Pytest |

Components will be introduced progressively as the architecture develops.

---

## 4. Current Implementation

### Milestone 1 — Network Sensor

The first implementation milestone establishes the foundation for network telemetry extraction.

**Completed: Packet Parser**

File:

```text
src/netsentry/sensor/packet_parser.py
```

The packet parser currently:

- Identifies IPv4 packets.
- Extracts source and destination IP addresses.
- Identifies TCP and UDP protocols.
- Extracts source and destination ports.
- Extracts TCP flags (e.g. `S`, `SA`, `PA`, `FA`, `R`).
- Calculates packet size.
- Ignores packets without an IPv4 layer.

Example structured event:

```json
{
  "src_ip": "192.168.1.10",
  "dst_ip": "8.8.8.8",
  "protocol": "TCP",
  "src_port": 5000,
  "dst_port": 443,
  "tcp_flags": "S",
  "packet_size": 60
}
```

**Tests implemented:**

- TCP packet parsing.
- UDP packet parsing.
- Non-IP packet handling.

All three initial unit tests pass.

**Completed: PCAP Reader**

File:

```text
src/netsentry/sensor/pcap_reader.py
```

The PCAP reader:

- Streams packets from `.pcap` and `.pcapng` files one at a time (large captures are never loaded fully into memory).
- Converts each IPv4 packet into an event using the packet parser.
- Adds the packet's capture time as a Unix `timestamp`.
- Skips non-IP packets and raises `FileNotFoundError` for missing files.

Usage from Python:

```python
from netsentry.sensor.pcap_reader import read_pcap

for event in read_pcap("data/capture.pcap"):
    print(event)
```

Or from the command line (prints one JSON event per line):

```bash
netsentry packets data/capture.pcap
```

**Completed: Flow Aggregator**

File:

```text
src/netsentry/sensor/flow_aggregator.py
```

The flow aggregator:

- Groups packet events into **bidirectional** flows keyed by the 5-tuple (IPs, ports, protocol); A→B and B→A packets belong to the same flow.
- Treats the first packet's sender as the flow's source ("forward" direction) and counts packets and bytes separately for each direction.
- Ends flows and records why in `end_reason`:
  - `rst`: a TCP RST is seen (the RST packet is included in the flow).
  - `fin`: both sides sent a FIN and the closing ACK arrived, or a new SYN reuses the 5-tuple after both FINs.
  - `idle`: no packets for longer than the idle timeout (default 60 seconds).
  - `active_timeout`: the flow lasted longer than the active timeout (default 30 minutes). The next packet starts a continuation flow that keeps the original source/destination orientation.
  - `flush`: the input ended while the flow was still open.
- Expires idle flows incrementally (flows are kept ordered by last activity), so it can process a stream without rescanning every active flow.

Example flow record:

```json
{
  "src_ip": "192.168.1.10",
  "dst_ip": "93.184.216.34",
  "src_port": 5000,
  "dst_port": 443,
  "protocol": "TCP",
  "start_time": 1700000000.0,
  "end_time": 1700000001.0,
  "duration": 1.0,
  "fwd_packets": 2,
  "bwd_packets": 1,
  "fwd_bytes": 100,
  "bwd_bytes": 1500,
  "total_packets": 3,
  "total_bytes": 1600,
  "end_reason": "fin"
}
```

Usage from Python:

```python
from netsentry.sensor.flow_aggregator import aggregate_flows
from netsentry.sensor.pcap_reader import read_pcap

for flow in aggregate_flows(read_pcap("data/capture.pcap"), idle_timeout=60):
    print(flow.to_dict())
```

Or from the command line (prints one JSON flow per line):

```bash
netsentry flows data/capture.pcap --idle-timeout 30 --active-timeout 600
```

Pass `--active-timeout 0` (or `active_timeout=None` in Python) to disable the active timeout.

**Not implemented yet:**

- Live packet capture.
- Telemetry transmission (sensor → ingestion API client).

### Milestone 2 — Telemetry Ingestion API (in progress)

**Completed: Flow ingestion endpoint**

Files:

```text
src/netsentry/ingestion/app.py       # FastAPI application
src/netsentry/ingestion/schemas.py   # request/response validation
src/netsentry/ingestion/sink.py      # where accepted flows go
```

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/health` | none | Liveness check |
| `POST` | `/v1/flows` | `X-API-Key` header | Submit a batch of flow records |

The ingestion API:

- Accepts batches of 1–1000 flow records, tagged with a `sensor_id`, and responds `202 Accepted` with a `batch_id`.
- Validates every flow strictly: valid IPv4/IPv6 addresses, ports in range, known protocol and `end_reason`, `end_time ≥ start_time`, totals that match the per-direction counters, ports present only for TCP/UDP, and no unknown fields. One invalid flow rejects the whole batch with `422`.
- Requires an API key (`NETSENTRY_API_KEY`, at least 16 characters). The server refuses to start without one, compares keys in constant time, and checks authentication before validation, so unauthenticated callers learn nothing about the schema.
- Binds to `127.0.0.1` by default.
- Hands accepted flows to a `FlowSink`. The current sink keeps a bounded number of flows in memory; the Kafka producer (phase 6) will implement the same interface.

Example request:

```bash
curl -X POST http://127.0.0.1:8000/v1/flows \
  -H "X-API-Key: $NETSENTRY_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"sensor_id": "laptop-01", "flows": [ ...flow records... ]}'
```

```json
{"batch_id": "90d0784a-93aa-4331-b05a-ed04e7ecbf1d", "accepted": 3}
```

Interactive API docs are served at `http://127.0.0.1:8000/docs` while the server runs.

**Not implemented yet:**

- Persistent storage / Kafka publishing (accepted flows currently live in memory only).
- Per-sensor API keys and rate limiting.

---

## 5. Project Structure

Current repository structure:

```text
NETSENTRY/
│
├── data/
│
├── src/
│   └── netsentry/
│       ├── __init__.py
│       ├── cli.py
│       │
│       ├── ingestion/
│       │   ├── __init__.py
│       │   ├── app.py
│       │   ├── schemas.py
│       │   └── sink.py
│       │
│       └── sensor/
│           ├── __init__.py
│           ├── flow_aggregator.py
│           ├── packet_parser.py
│           └── pcap_reader.py
│
├── tests/
│   ├── test_cli.py
│   ├── test_flow_aggregator.py
│   ├── test_ingestion_api.py
│   ├── test_packet_parser.py
│   └── test_pcap_reader.py
│
├── pyproject.toml
└── README.md
```

The structure will evolve as additional services and modules are introduced.

---

## 6. Development Setup

### Prerequisites

- Python 3
- Git
- macOS, Linux, or another supported development environment

### Clone the repository

```bash
git clone <repository-url>
cd NETSENTRY
```

### Create a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### Install NETSENTRY

Installs the package in editable mode (code changes apply immediately) along with its dependencies, the ingestion API packages and the test tools:

```bash
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

On a machine that only runs the sensor, `pip install -e .` is enough; add the `api` extra (`pip install -e ".[api]"`) where the ingestion API runs.

### Run tests

```bash
pytest -v
```

### Use the command-line tool

```bash
netsentry packets data/capture.pcap    # one JSON event per IPv4 packet
netsentry flows data/capture.pcap      # one JSON record per network flow
netsentry flows -h                     # flow options (timeouts)
```

Run the ingestion API:

```bash
export NETSENTRY_API_KEY=$(python -c "import secrets; print(secrets.token_urlsafe(32))")
netsentry serve                        # http://127.0.0.1:8000 (see --host / --port)
```

To record a capture of your own traffic (only on networks you are authorized to monitor):

```bash
sudo tcpdump -i en0 -w data/capture.pcap -G 30 -W 1
```

---

## 7. Development Roadmap

| Phase | Milestone | Status |
|---|---|---|
| 1 | Python environment and project setup | Complete |
| 2 | Basic packet parser | Complete |
| 3 | PCAP file reader | Complete |
| 4 | Network flow aggregation | Complete |
| 5 | Telemetry ingestion API | In progress |
| 6 | Kafka event pipeline | Planned |
| 7 | Rule-based detection engine | Planned |
| 8 | ML-based anomaly detection | Planned |
| 9 | Alert correlation | Planned |
| 10 | Incident management | Planned |
| 11 | Database and analytics integration | Planned |
| 12 | Security dashboard | Planned |
| 13 | Observability and deployment | Planned |
| 14 | Load testing and hardening | Planned |

---

## 8. Engineering Principles

NETSENTRY will follow these principles throughout development:

1. **Modularity:** Components should have clearly defined responsibilities.
2. **Testability:** Important functionality should have automated tests.
3. **Scalability:** Architecture should support increasing telemetry volumes.
4. **Reliability:** Services should handle failures, retries, and recovery.
5. **Observability:** System health, throughput, latency, and errors should be measurable.
6. **Security:** Telemetry ingestion and administrative operations must be protected.
7. **Reproducibility:** Development and testing should be repeatable.

---

## 9. Security and Responsible Use

NETSENTRY is intended for defensive security monitoring and authorized network analysis.

Initial development will prioritize offline packet capture analysis using PCAP files. Live packet capture will only be used on networks and interfaces for which the operator has explicit authorization.

The platform is intended to support legitimate security monitoring, threat detection, and incident investigation.

---

## 10. Long-Term Objectives

The project will eventually be evaluated against measurable engineering criteria:

- Packet processing throughput.
- Telemetry ingestion latency.
- Detection precision and recall.
- False-positive rate.
- Resource utilization.
- Event processing reliability.
- Recovery after service failures.
- Performance under concurrent workloads.

These metrics will help determine whether NETSENTRY is becoming a reliable security platform rather than simply accumulating features.

---

**NETSENTRY — From Network Telemetry to Actionable Security Intelligence.**
