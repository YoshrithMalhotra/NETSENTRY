"""
Flow aggregation: group packet events into bidirectional network flows.

A flow is the set of packets exchanged between two endpoints over one
protocol, identified by its 5-tuple (IPs, ports, protocol). Packets in both
directions belong to the same flow; the first packet seen defines the
"forward" direction. A flow ends when it has been idle for longer than the
idle timeout, and a later packet with the same 5-tuple starts a new flow.
"""

import argparse
import json
import sys
from collections import OrderedDict
from dataclasses import dataclass
from typing import Iterable, Iterator, Optional

DEFAULT_IDLE_TIMEOUT = 60.0


@dataclass
class Flow:
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: str
    start_time: float
    end_time: float
    fwd_packets: int = 0
    bwd_packets: int = 0
    fwd_bytes: int = 0
    bwd_bytes: int = 0

    @property
    def duration(self) -> float:
        return self.end_time - self.start_time

    @property
    def total_packets(self) -> int:
        return self.fwd_packets + self.bwd_packets

    @property
    def total_bytes(self) -> int:
        return self.fwd_bytes + self.bwd_bytes

    def is_forward(self, event: dict) -> bool:
        return event["src_ip"] == self.src_ip and event["src_port"] == self.src_port

    def add_packet(self, event: dict) -> None:
        size = event["packet_size"]
        if self.is_forward(event):
            self.fwd_packets += 1
            self.fwd_bytes += size
        else:
            self.bwd_packets += 1
            self.bwd_bytes += size

        timestamp = event["timestamp"]
        self.start_time = min(self.start_time, timestamp)
        self.end_time = max(self.end_time, timestamp)

    def to_dict(self) -> dict:
        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration": self.duration,
            "fwd_packets": self.fwd_packets,
            "bwd_packets": self.bwd_packets,
            "fwd_bytes": self.fwd_bytes,
            "bwd_bytes": self.bwd_bytes,
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
        }


def flow_key(event: dict) -> tuple:
    """Direction-independent key: A->B and B->A map to the same flow."""

    a = (event["src_ip"], event["src_port"])
    b = (event["dst_ip"], event["dst_port"])
    return (event["protocol"],) + ((a, b) if a <= b else (b, a))


class FlowAggregator:
    """
    Incrementally builds flows from timestamped packet events.

    Feed events in capture order with `add()`; it returns any flows that
    expired before that event. Call `flush()` at the end of input to close
    the remaining active flows.
    """

    def __init__(self, idle_timeout: float = DEFAULT_IDLE_TIMEOUT):
        if idle_timeout <= 0:
            raise ValueError("idle_timeout must be positive")
        self.idle_timeout = idle_timeout
        # Ordered by last activity (least recent first), so idle flows are
        # always at the front and expiry never scans the whole table.
        self._active: "OrderedDict[tuple, Flow]" = OrderedDict()

    @property
    def active_flow_count(self) -> int:
        return len(self._active)

    def add(self, event: dict) -> list:
        timestamp = event["timestamp"]
        expired = self._expire(timestamp)

        key = flow_key(event)
        flow = self._active.get(key)
        if flow is None:
            flow = Flow(
                src_ip=event["src_ip"],
                dst_ip=event["dst_ip"],
                src_port=event["src_port"],
                dst_port=event["dst_port"],
                protocol=event["protocol"],
                start_time=timestamp,
                end_time=timestamp,
            )
            self._active[key] = flow
        else:
            self._active.move_to_end(key)

        flow.add_packet(event)
        return expired

    def flush(self) -> list:
        flows = list(self._active.values())
        self._active.clear()
        return flows

    def _expire(self, now: float) -> list:
        expired = []
        while self._active:
            key, flow = next(iter(self._active.items()))
            if now - flow.end_time <= self.idle_timeout:
                break
            del self._active[key]
            expired.append(flow)
        return expired


def aggregate_flows(
    events: Iterable[dict], idle_timeout: float = DEFAULT_IDLE_TIMEOUT
) -> Iterator[Flow]:
    """Yield completed flows from a stream of timestamped packet events."""

    aggregator = FlowAggregator(idle_timeout=idle_timeout)
    for event in events:
        yield from aggregator.add(event)
    yield from aggregator.flush()


def main(argv=None) -> int:
    from netsentry.sensor.pcap_reader import read_pcap

    parser = argparse.ArgumentParser(
        description="Print the network flows in a PCAP file as JSON lines."
    )
    parser.add_argument("pcap", help="path to a .pcap or .pcapng file")
    parser.add_argument(
        "--idle-timeout",
        type=float,
        default=DEFAULT_IDLE_TIMEOUT,
        help=f"seconds of inactivity before a flow ends (default {DEFAULT_IDLE_TIMEOUT:g})",
    )
    args = parser.parse_args(argv)

    try:
        for flow in aggregate_flows(read_pcap(args.pcap), args.idle_timeout):
            print(json.dumps(flow.to_dict()))
    except FileNotFoundError as exc:
        print(exc, file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
