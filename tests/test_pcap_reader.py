import json

import pytest
from scapy.all import ARP, IP, TCP, UDP, Ether, wrpcap

from netsentry.sensor.pcap_reader import main, read_pcap


@pytest.fixture
def sample_pcap(tmp_path):
    tcp = Ether() / IP(src="192.168.1.10", dst="8.8.8.8") / TCP(sport=5000, dport=443)
    arp = Ether() / ARP()
    udp = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1234, dport=53)

    tcp.time = 1700000000.25
    arp.time = 1700000001.0
    udp.time = 1700000002.5

    path = tmp_path / "sample.pcap"
    wrpcap(str(path), [tcp, arp, udp])
    return path


def test_reads_ip_packets_in_order(sample_pcap):
    events = list(read_pcap(sample_pcap))

    assert [e["protocol"] for e in events] == ["TCP", "UDP"]
    assert events[0]["src_ip"] == "192.168.1.10"
    assert events[0]["dst_port"] == 443
    assert events[1]["dst_ip"] == "10.0.0.2"
    assert events[1]["dst_port"] == 53


def test_events_carry_capture_timestamp(sample_pcap):
    events = list(read_pcap(sample_pcap))

    assert events[0]["timestamp"] == pytest.approx(1700000000.25)
    assert events[1]["timestamp"] == pytest.approx(1700000002.5)


def test_empty_pcap_yields_nothing(tmp_path):
    path = tmp_path / "empty.pcap"
    wrpcap(str(path), [])

    assert list(read_pcap(path)) == []


def test_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        list(read_pcap(tmp_path / "does-not-exist.pcap"))


def test_cli_prints_json_lines(sample_pcap, capsys):
    assert main([str(sample_pcap)]) == 0

    lines = capsys.readouterr().out.strip().splitlines()
    events = [json.loads(line) for line in lines]
    assert [e["protocol"] for e in events] == ["TCP", "UDP"]


def test_cli_missing_file_returns_error(tmp_path, capsys):
    assert main([str(tmp_path / "nope.pcap")]) == 1
    assert "not found" in capsys.readouterr().err
