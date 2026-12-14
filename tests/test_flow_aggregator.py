import json

import pytest
from scapy.all import IP, TCP, UDP, Ether, wrpcap

from netsentry.sensor.flow_aggregator import (
    FlowAggregator,
    aggregate_flows,
    flow_key,
    main,
)


def event(src, dst, sport, dport, ts, size=100, protocol="TCP"):
    return {
        "src_ip": src,
        "dst_ip": dst,
        "protocol": protocol,
        "src_port": sport,
        "dst_port": dport,
        "packet_size": size,
        "timestamp": ts,
    }


CLIENT, SERVER = "192.168.1.10", "93.184.216.34"


def test_flow_key_is_direction_independent():
    out = event(CLIENT, SERVER, 5000, 443, 0)
    back = event(SERVER, CLIENT, 443, 5000, 0)

    assert flow_key(out) == flow_key(back)


def test_both_directions_form_one_flow():
    events = [
        event(CLIENT, SERVER, 5000, 443, 10.0, size=60),
        event(SERVER, CLIENT, 443, 5000, 10.5, size=1500),
        event(CLIENT, SERVER, 5000, 443, 11.0, size=40),
    ]

    flows = list(aggregate_flows(events))

    assert len(flows) == 1
    flow = flows[0]
    assert (flow.src_ip, flow.src_port) == (CLIENT, 5000)
    assert (flow.dst_ip, flow.dst_port) == (SERVER, 443)
    assert (flow.fwd_packets, flow.bwd_packets) == (2, 1)
    assert (flow.fwd_bytes, flow.bwd_bytes) == (100, 1500)
    assert flow.total_bytes == 1600
    assert flow.start_time == 10.0
    assert flow.duration == pytest.approx(1.0)


def test_different_tuples_are_separate_flows():
    events = [
        event(CLIENT, SERVER, 5000, 443, 1.0),
        event(CLIENT, SERVER, 5001, 443, 1.1),
        event(CLIENT, SERVER, 5000, 443, 1.2, protocol="UDP"),
    ]

    assert len(list(aggregate_flows(events))) == 3


def test_idle_timeout_splits_flow():
    events = [
        event(CLIENT, SERVER, 5000, 443, 0.0),
        event(CLIENT, SERVER, 5000, 443, 5.0),
        event(CLIENT, SERVER, 5000, 443, 100.0),
    ]

    flows = list(aggregate_flows(events, idle_timeout=30))

    assert [f.total_packets for f in flows] == [2, 1]
    assert flows[1].start_time == 100.0


def test_add_returns_flows_expired_by_new_event():
    agg = FlowAggregator(idle_timeout=10)

    assert agg.add(event(CLIENT, SERVER, 5000, 443, 0.0)) == []
    assert agg.add(event("10.0.0.1", "10.0.0.2", 1234, 53, 5.0)) == []

    expired = agg.add(event("10.0.0.3", "10.0.0.4", 1234, 53, 12.0))

    assert [f.src_port for f in expired] == [5000]
    assert agg.active_flow_count == 2


def test_activity_keeps_flow_alive():
    agg = FlowAggregator(idle_timeout=10)
    agg.add(event(CLIENT, SERVER, 5000, 443, 0.0))
    agg.add(event("10.0.0.1", "10.0.0.2", 1234, 53, 1.0))
    agg.add(event(SERVER, CLIENT, 443, 5000, 8.0))  # reply refreshes the flow

    expired = agg.add(event("10.0.0.3", "10.0.0.4", 1, 2, 15.0))

    assert [f.src_ip for f in expired] == ["10.0.0.1"]


def test_flush_returns_and_clears_active_flows():
    agg = FlowAggregator()
    agg.add(event(CLIENT, SERVER, 5000, 443, 0.0))

    assert len(agg.flush()) == 1
    assert agg.active_flow_count == 0
    assert agg.flush() == []


def test_portless_protocol_flows():
    events = [
        event("10.0.0.1", "10.0.0.2", None, None, 0.0, protocol="OTHER"),
        event("10.0.0.2", "10.0.0.1", None, None, 0.1, protocol="OTHER"),
    ]

    flows = list(aggregate_flows(events))

    assert len(flows) == 1
    assert (flows[0].fwd_packets, flows[0].bwd_packets) == (1, 1)


def test_invalid_timeout_rejected():
    with pytest.raises(ValueError):
        FlowAggregator(idle_timeout=0)


def test_cli_prints_flows_from_pcap(tmp_path, capsys):
    packets = [
        Ether() / IP(src=CLIENT, dst=SERVER) / TCP(sport=5000, dport=443),
        Ether() / IP(src=SERVER, dst=CLIENT) / TCP(sport=443, dport=5000),
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1234, dport=53),
    ]
    for i, packet in enumerate(packets):
        packet.time = 1700000000 + i
    path = tmp_path / "flows.pcap"
    wrpcap(str(path), packets)

    assert main([str(path)]) == 0

    flows = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert len(flows) == 2
    tcp = next(f for f in flows if f["protocol"] == "TCP")
    assert (tcp["fwd_packets"], tcp["bwd_packets"]) == (1, 1)
