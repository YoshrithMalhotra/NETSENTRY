"""
Flow aggregation: group packet events into bidirectional network flows.

A flow is the set of packets exchanged between two endpoints over one
protocol, identified by its 5-tuple (IPs, ports, protocol). Packets in both
directions belong to the same flow; the first packet seen defines the
"forward" direction.

A flow ends when one of these happens (recorded in `Flow.end_reason`):

- "rst":            a TCP RST is seen (the RST packet is included).
- "fin":            both sides have sent a FIN and the closing ACK arrives,
                    or a new SYN reuses the 5-tuple after both FINs.
- "idle":           no packets for longer than the idle timeout.
- "active_timeout": the flow has lasted longer than the active timeout; the
                    next packet starts a continuation flow with the same
                    orientation.
- "flush":          the input ended while the flow was still open.
"""

import argparse
import json
import sys
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Iterable, Iterator, Optional

DEFAULT_IDLE_TIMEOUT = 60.0
DEFAULT_ACTIVE_TIMEOUT = 1800.0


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
    end_reason: Optional[str] = None
    _fin_fwd: bool = field(default=False, repr=False, compare=False)
    _fin_bwd: bool = field(default=False, repr=False, compare=False)

    @classmethod
    def from_event(cls, event: dict) -> "Flow":
        return cls(
            src_ip=event["src_ip"],
            dst_ip=event["dst_ip"],
            src_port=event["src_port"],
            dst_port=event["dst_port"],
            protocol=event["protocol"],
            start_time=event["timestamp"],
            end_time=event["timestamp"],
        )

    def continuation(self, timestamp: float) -> "Flow":
        """A fresh flow for the same connection, keeping its orientation."""
        return Flow(
            src_ip=self.src_ip,
            dst_ip=self.dst_ip,
            src_port=self.src_port,
            dst_port=self.dst_port,
            protocol=self.protocol,
            start_time=timestamp,
            end_time=timestamp,
        )

    @property
    def duration(self) -> float:
        return self.end_time - self.start_time

    @property
    def total_packets(self) -> int:
        return self.fwd_packets + self.bwd_packets

    @property
    def total_bytes(self) -> int:
        return self.fwd_bytes + self.bwd_bytes

    @property
    def fin_complete(self) -> bool:
        """Both sides have sent a FIN."""
        return self._fin_fwd and self._fin_bwd

    def is_forward(self, event: dict) -> bool:
        return event["src_ip"] == self.src_ip and event["src_port"] == self.src_port

    def add_packet(self, event: dict) -> None:
        size = event["packet_size"]
        forward = self.is_forward(event)
        if forward:
            self.fwd_packets += 1
            self.fwd_bytes += size
        else:
            self.bwd_packets += 1
            self.bwd_bytes += size

        if "F" in (event.get("tcp_flags") or ""):
            if forward:
                self._fin_fwd = True
            else:
                self._fin_bwd = True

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
            "end_reason": self.end_reason,
        }


def flow_key(event: dict) -> tuple:
    """Direction-independent key: A->B and B->A map to the same flow."""

    a = (event["src_ip"], event["src_port"])
    b = (event["dst_ip"], event["dst_port"])
    return (event["protocol"],) + ((a, b) if a <= b else (b, a))


def _is_new_connection(flags: str) -> bool:
    return "S" in flags and "A" not in flags


def _is_closing_ack(flags: str) -> bool:
    return "A" in flags and not any(f in flags for f in "SFR")


class FlowAggregator:
    """
    Incrementally builds flows from timestamped packet events.

    Feed events in capture order with `add()`; it returns any flows that
    finished up to and including that event. Call `flush()` at the end of
    input to close the remaining active flows.
    """

    def __init__(
        self,
        idle_timeout: float = DEFAULT_IDLE_TIMEOUT,
        active_timeout: Optional[float] = DEFAULT_ACTIVE_TIMEOUT,
    ):
        if idle_timeout <= 0:
            raise ValueError("idle_timeout must be positive")
        if active_timeout is not None and active_timeout <= 0:
            raise ValueError("active_timeout must be positive or None")
        self.idle_timeout = idle_timeout
        self.active_timeout = active_timeout
        # Ordered by last activity (least recent first), so idle flows are
        # always at the front and expiry never scans the whole table.
        self._active: "OrderedDict[tuple, Flow]" = OrderedDict()

    @property
    def active_flow_count(self) -> int:
        return len(self._active)

    def add(self, event: dict) -> list:
        timestamp = event["timestamp"]
        flags = event.get("tcp_flags") or ""
        finished = self._expire(timestamp)

        key = flow_key(event)
        flow = self._active.get(key)

        if flow is not None:
            if (
                self.active_timeout is not None
                and timestamp - flow.start_time >= self.active_timeout
            ):
                continuation = flow.continuation(timestamp)
                finished.append(self._close(key, "active_timeout"))
                flow = continuation
                self._active[key] = flow
            elif flow.fin_complete and _is_new_connection(flags):
                finished.append(self._close(key, "fin"))
                flow = None
            else:
                self._active.move_to_end(key)

        if flow is None:
            flow = Flow.from_event(event)
            self._active[key] = flow

        was_fin_complete = flow.fin_complete
        flow.add_packet(event)

        if "R" in flags:
            finished.append(self._close(key, "rst"))
        elif was_fin_complete and _is_closing_ack(flags):
            finished.append(self._close(key, "fin"))

        return finished

    def flush(self) -> list:
        flows = list(self._active.values())
        for flow in flows:
            flow.end_reason = "flush"
        self._active.clear()
        return flows

    def _close(self, key: tuple, reason: str) -> Flow:
        flow = self._active.pop(key)
        flow.end_reason = reason
        return flow

    def _expire(self, now: float) -> list:
        expired = []
        while self._active:
            key, flow = next(iter(self._active.items()))
            if now - flow.end_time <= self.idle_timeout:
                break
            expired.append(self._close(key, "idle"))
        return expired


def aggregate_flows(
    events: Iterable[dict],
    idle_timeout: float = DEFAULT_IDLE_TIMEOUT,
    active_timeout: Optional[float] = DEFAULT_ACTIVE_TIMEOUT,
) -> Iterator[Flow]:
    """Yield completed flows from a stream of timestamped packet events."""

    aggregator = FlowAggregator(idle_timeout, active_timeout)
    for event in events:
        yield from aggregator.add(event)
    yield from aggregator.flush()


def main(argv=None, prog=None) -> int:
    from netsentry.sensor.pcap_reader import read_pcap

    parser = argparse.ArgumentParser(
        prog=prog,
        description="Print the network flows in a PCAP file as JSON lines."
    )
    parser.add_argument("pcap", help="path to a .pcap or .pcapng file")
    parser.add_argument(
        "--idle-timeout",
        type=float,
        default=DEFAULT_IDLE_TIMEOUT,
        help=f"seconds of inactivity before a flow ends (default {DEFAULT_IDLE_TIMEOUT:g})",
    )
    parser.add_argument(
        "--active-timeout",
        type=float,
        default=DEFAULT_ACTIVE_TIMEOUT,
        help=(
            "maximum seconds a flow may last before it is split; 0 disables "
            f"(default {DEFAULT_ACTIVE_TIMEOUT:g})"
        ),
    )
    args = parser.parse_args(argv)
    active_timeout = args.active_timeout or None

    try:
        for flow in aggregate_flows(read_pcap(args.pcap), args.idle_timeout, active_timeout):
            print(json.dumps(flow.to_dict()))
    except FileNotFoundError as exc:
        print(exc, file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
