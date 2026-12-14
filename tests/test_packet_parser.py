
from scapy.all import IP, TCP, UDP, Ether

from netsentry.sensor.packet_parser import parse_packet


def test_tcp_packet():
    packet = Ether() / IP(src="192.168.1.10", dst="8.8.8.8") / TCP(
        sport=5000, dport=443
    )

    event = parse_packet(packet)

    assert event["src_ip"] == "192.168.1.10"
    assert event["dst_ip"] == "8.8.8.8"
    assert event["protocol"] == "TCP"
    assert event["src_port"] == 5000
    assert event["dst_port"] == 443
    assert event["tcp_flags"] == "S"


def test_tcp_flags_extracted():
    packet = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(flags="FA")

    assert parse_packet(packet)["tcp_flags"] == "FA"


def test_udp_packet():
    packet = IP(src="10.0.0.1", dst="10.0.0.2") / UDP(
        sport=1234, dport=53
    )

    event = parse_packet(packet)

    assert event["protocol"] == "UDP"
    assert event["src_port"] == 1234
    assert event["dst_port"] == 53
    assert event["tcp_flags"] is None


def test_non_ip_packet():
    packet = Ether()

    assert parse_packet(packet) is None
