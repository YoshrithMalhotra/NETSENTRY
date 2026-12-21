import pytest
from fastapi.testclient import TestClient

from netsentry.cli import main as cli_main
from netsentry.ingestion.app import create_app
from netsentry.ingestion.schemas import MAX_BATCH_SIZE
from netsentry.ingestion.sink import InMemoryFlowSink
from netsentry.sensor.flow_aggregator import aggregate_flows

API_KEY = "test-key-0123456789abcdef"
AUTH = {"X-API-Key": API_KEY}


@pytest.fixture
def sink():
    return InMemoryFlowSink()


@pytest.fixture
def client(sink):
    return TestClient(create_app(api_key=API_KEY, sink=sink))


def flow(**overrides):
    record = {
        "src_ip": "192.168.1.10",
        "dst_ip": "93.184.216.34",
        "src_port": 5000,
        "dst_port": 443,
        "protocol": "TCP",
        "start_time": 1700000000.0,
        "end_time": 1700000001.5,
        "duration": 1.5,
        "fwd_packets": 5,
        "bwd_packets": 3,
        "fwd_bytes": 470,
        "bwd_bytes": 1562,
        "total_packets": 8,
        "total_bytes": 2032,
        "end_reason": "fin",
    }
    record.update(overrides)
    return record


def batch(*flows, sensor_id="sensor-01"):
    return {"sensor_id": sensor_id, "flows": list(flows) or [flow()]}


# --- health and happy path -------------------------------------------------


def test_health_needs_no_auth(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_accepts_valid_batch(client, sink):
    response = client.post("/v1/flows", json=batch(flow(), flow(src_port=5001)), headers=AUTH)

    assert response.status_code == 202
    body = response.json()
    assert body["accepted"] == 2
    assert body["batch_id"]

    stored = sink.flows
    assert len(stored) == 2
    assert stored[0]["sensor_id"] == "sensor-01"
    assert stored[0]["batch_id"] == body["batch_id"]
    assert stored[0]["src_ip"] == "192.168.1.10"
    assert "received_at" in stored[0]


def test_accepts_flows_produced_by_the_sensor(client, sink):
    """Contract test: the sensor's own output must pass API validation."""
    events = [
        {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "protocol": "TCP", "src_port": 1234,
         "dst_port": 80, "tcp_flags": "S", "packet_size": 60, "timestamp": 0.0},
        {"src_ip": "10.0.0.2", "dst_ip": "10.0.0.1", "protocol": "TCP", "src_port": 80,
         "dst_port": 1234, "tcp_flags": "RA", "packet_size": 54, "timestamp": 0.01},
        {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.9", "protocol": "OTHER", "src_port": None,
         "dst_port": None, "tcp_flags": None, "packet_size": 98, "timestamp": 1.0},
        {"src_ip": "fe80::1", "dst_ip": "fe80::2", "protocol": "UDP", "src_port": 5353,
         "dst_port": 5353, "tcp_flags": None, "packet_size": 120, "timestamp": 2.0},
    ]
    flows = [f.to_dict() for f in aggregate_flows(events)]

    response = client.post("/v1/flows", json=batch(*flows), headers=AUTH)

    assert response.status_code == 202, response.json()
    assert response.json()["accepted"] == 3
    assert len(sink) == 3


# --- authentication --------------------------------------------------------


def test_missing_api_key_rejected(client, sink):
    response = client.post("/v1/flows", json=batch())

    assert response.status_code == 401
    assert len(sink) == 0


def test_wrong_api_key_rejected(client, sink):
    response = client.post("/v1/flows", json=batch(), headers={"X-API-Key": "nope"})

    assert response.status_code == 401
    assert len(sink) == 0


def test_auth_checked_before_validation(client):
    # Unauthenticated callers must not learn anything about the schema.
    response = client.post("/v1/flows", json={"garbage": True})

    assert response.status_code == 401


def test_app_requires_api_key(monkeypatch):
    monkeypatch.delenv("NETSENTRY_API_KEY", raising=False)

    with pytest.raises(RuntimeError, match="NETSENTRY_API_KEY"):
        create_app()


def test_app_rejects_short_api_key():
    with pytest.raises(RuntimeError, match="at least"):
        create_app(api_key="short")


def test_app_reads_api_key_from_env(monkeypatch):
    monkeypatch.setenv("NETSENTRY_API_KEY", API_KEY)
    client = TestClient(create_app(sink=InMemoryFlowSink()))

    assert client.post("/v1/flows", json=batch(), headers=AUTH).status_code == 202


# --- validation ------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_flow",
    [
        pytest.param(flow(src_ip="999.1.1.1"), id="invalid-ip"),
        pytest.param(flow(dst_port=70000), id="port-out-of-range"),
        pytest.param(flow(protocol="ICMP"), id="unknown-protocol"),
        pytest.param(flow(end_reason="unknown"), id="unknown-end-reason"),
        pytest.param(flow(end_time=1699999999.0, duration=-1.0), id="ends-before-start"),
        pytest.param(flow(duration=99.0), id="duration-mismatch"),
        pytest.param(flow(total_packets=7), id="packet-total-mismatch"),
        pytest.param(flow(total_bytes=1), id="byte-total-mismatch"),
        pytest.param(flow(fwd_packets=-1, total_packets=2), id="negative-count"),
        pytest.param(flow(fwd_packets=0, bwd_packets=0, fwd_bytes=0, bwd_bytes=0,
                          total_packets=0, total_bytes=0), id="empty-flow"),
        pytest.param(flow(src_port=None, dst_port=None), id="tcp-without-ports"),
        pytest.param(flow(protocol="OTHER"), id="other-with-ports"),
        pytest.param(flow(extra_field=1), id="unknown-field"),
    ],
)
def test_invalid_flow_rejected(client, sink, bad_flow):
    response = client.post("/v1/flows", json=batch(bad_flow), headers=AUTH)

    assert response.status_code == 422
    assert len(sink) == 0


def test_one_bad_flow_rejects_whole_batch(client, sink):
    response = client.post("/v1/flows", json=batch(flow(), flow(src_ip="nope")), headers=AUTH)

    assert response.status_code == 422
    assert len(sink) == 0


@pytest.mark.parametrize("sensor_id", ["", "has space", "x" * 65, "semi;colon"])
def test_invalid_sensor_id_rejected(client, sensor_id):
    response = client.post("/v1/flows", json=batch(sensor_id=sensor_id), headers=AUTH)

    assert response.status_code == 422


def test_empty_batch_rejected(client):
    response = client.post("/v1/flows", json={"sensor_id": "s1", "flows": []}, headers=AUTH)

    assert response.status_code == 422


def test_oversized_batch_rejected(client):
    flows = [flow()] * (MAX_BATCH_SIZE + 1)

    response = client.post("/v1/flows", json=batch(*flows), headers=AUTH)

    assert response.status_code == 422


# --- sink and CLI ----------------------------------------------------------


def test_in_memory_sink_is_bounded():
    sink = InMemoryFlowSink(max_flows=2)
    sink.publish("b1", "s1", [{"n": 1}, {"n": 2}, {"n": 3}])

    assert [f["n"] for f in sink.flows] == [2, 3]


def test_serve_without_api_key_exits_cleanly(monkeypatch, capsys):
    monkeypatch.delenv("NETSENTRY_API_KEY", raising=False)

    assert cli_main(["serve"]) == 1
    assert "NETSENTRY_API_KEY" in capsys.readouterr().err
