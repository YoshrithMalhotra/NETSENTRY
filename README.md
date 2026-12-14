
# NETSENTRY

### Distributed Network Threat Detection & Intelligence Platform

NETSENTRY is a production-oriented network security platform designed to collect, process, analyze, and monitor network telemetry across distributed environments.

It aims to help security teams identify suspicious network activity, detect potential threats, correlate related alerts, and investigate security incidents through a centralized interface.

**Project Status:** Early Development  
**Current Milestone:** Network Sensor — Flow Aggregation  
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
PYTHONPATH=src python -m netsentry.sensor.pcap_reader data/capture.pcap
```

**Not implemented yet:**

- Live packet capture.
- Network flow aggregation.
- Telemetry transmission.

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
│       │
│       └── sensor/
│           ├── __init__.py
│           ├── packet_parser.py
│           └── pcap_reader.py
│
├── tests/
│   ├── test_packet_parser.py
│   └── test_pcap_reader.py
│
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

### Install dependencies

```bash
python -m pip install --upgrade pip
pip install scapy pytest
```

### Run tests

```bash
PYTHONPATH=src pytest -v
```

---

## 7. Development Roadmap

| Phase | Milestone | Status |
|---|---|---|
| 1 | Python environment and project setup | Complete |
| 2 | Basic packet parser | Complete |
| 3 | PCAP file reader | Complete |
| 4 | Network flow aggregation | Next |
| 5 | Telemetry ingestion API | Planned |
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
