"""
Destinations for validated telemetry.

The API hands every accepted batch to a `FlowSink`. For now the only sink
keeps flows in memory; the Kafka producer (roadmap phase 6) will implement the
same `publish` method, so the API itself will not need to change.
"""

import time
from collections import deque
from typing import Deque, List, Protocol


class FlowSink(Protocol):
    def publish(self, batch_id: str, sensor_id: str, flows: List[dict]) -> None:
        ...


class InMemoryFlowSink:
    """Bounded in-memory sink; the oldest flows are dropped once it is full."""

    def __init__(self, max_flows: int = 100_000):
        self._flows: Deque[dict] = deque(maxlen=max_flows)

    def publish(self, batch_id: str, sensor_id: str, flows: List[dict]) -> None:
        received_at = time.time()
        for flow in flows:
            self._flows.append(
                {
                    **flow,
                    "sensor_id": sensor_id,
                    "batch_id": batch_id,
                    "received_at": received_at,
                }
            )

    @property
    def flows(self) -> List[dict]:
        return list(self._flows)

    def __len__(self) -> int:
        return len(self._flows)
