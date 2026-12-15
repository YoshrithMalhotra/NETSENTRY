"""
Offline PCAP ingestion: stream packets from a capture file as structured events.
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Iterator

from scapy.all import PcapReader

from netsentry.sensor.packet_parser import parse_packet


def read_pcap(path) -> Iterator[dict]:
    """
    Yield a structured network event for every IPv4 packet in a pcap/pcapng file.

    Packets are read one at a time, so large captures are never loaded fully
    into memory. Packets without an IPv4 layer are skipped. Each event carries
    the packet's capture time as a Unix timestamp (float seconds).
    """

    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"PCAP file not found: {path}")

    with PcapReader(str(path)) as reader:
        for packet in reader:
            event = parse_packet(packet)
            if event is None:
                continue
            event["timestamp"] = float(packet.time)
            yield event


def main(argv=None, prog=None) -> int:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Print the IPv4 events in a PCAP file as JSON lines."
    )
    parser.add_argument("pcap", help="path to a .pcap or .pcapng file")
    args = parser.parse_args(argv)

    try:
        for event in read_pcap(args.pcap):
            print(json.dumps(event))
    except FileNotFoundError as exc:
        print(exc, file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
