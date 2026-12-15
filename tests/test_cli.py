import json

from scapy.all import IP, TCP, Ether, wrpcap

from netsentry.cli import main


def make_pcap(tmp_path):
    packet = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80)
    packet.time = 1700000000
    path = tmp_path / "one.pcap"
    wrpcap(str(path), [packet])
    return str(path)


def test_packets_command(tmp_path, capsys):
    assert main(["packets", make_pcap(tmp_path)]) == 0

    event = json.loads(capsys.readouterr().out)
    assert event["dst_port"] == 80


def test_flows_command(tmp_path, capsys):
    assert main(["flows", make_pcap(tmp_path), "--idle-timeout", "5"]) == 0

    flow = json.loads(capsys.readouterr().out)
    assert flow["total_packets"] == 1
    assert flow["end_reason"] == "flush"


def test_help_lists_commands(capsys):
    assert main(["--help"]) == 0

    out = capsys.readouterr().out
    assert "packets" in out and "flows" in out


def test_no_command_prints_usage_and_fails(capsys):
    assert main([]) == 2
    assert "usage: netsentry" in capsys.readouterr().out


def test_unknown_command_fails(capsys):
    assert main(["bogus"]) == 2
    assert "unknown command" in capsys.readouterr().err
