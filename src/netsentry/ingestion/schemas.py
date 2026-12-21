"""
Request and response models for the ingestion API.

`FlowRecord` mirrors `netsentry.sensor.flow_aggregator.Flow.to_dict()`.
Validation is strict on purpose: unknown fields are rejected and derived
fields must agree with the raw counters, so schema drift between sensors and
the API fails loudly at the edge instead of corrupting downstream data.
"""

from typing import Annotated, List, Literal, Optional

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    NonNegativeFloat,
    NonNegativeInt,
    model_validator,
)

MAX_BATCH_SIZE = 1000

Port = Annotated[int, Field(ge=0, le=65535)]


class FlowRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    src_ip: IPvAnyAddress
    dst_ip: IPvAnyAddress
    src_port: Optional[Port]
    dst_port: Optional[Port]
    protocol: Literal["TCP", "UDP", "OTHER"]
    start_time: NonNegativeFloat
    end_time: NonNegativeFloat
    duration: NonNegativeFloat
    fwd_packets: NonNegativeInt
    bwd_packets: NonNegativeInt
    fwd_bytes: NonNegativeInt
    bwd_bytes: NonNegativeInt
    total_packets: NonNegativeInt
    total_bytes: NonNegativeInt
    end_reason: Literal["fin", "rst", "idle", "active_timeout", "flush"]

    @model_validator(mode="after")
    def check_consistency(self) -> "FlowRecord":
        if self.end_time < self.start_time:
            raise ValueError("end_time must not be before start_time")
        if abs(self.duration - (self.end_time - self.start_time)) > 1e-6:
            raise ValueError("duration must equal end_time - start_time")
        if self.total_packets != self.fwd_packets + self.bwd_packets:
            raise ValueError("total_packets must equal fwd_packets + bwd_packets")
        if self.total_bytes != self.fwd_bytes + self.bwd_bytes:
            raise ValueError("total_bytes must equal fwd_bytes + bwd_bytes")
        if self.total_packets == 0:
            raise ValueError("a flow must contain at least one packet")

        has_ports = self.src_port is not None and self.dst_port is not None
        no_ports = self.src_port is None and self.dst_port is None
        if self.protocol in ("TCP", "UDP") and not has_ports:
            raise ValueError(f"{self.protocol} flows must have both ports")
        if self.protocol == "OTHER" and not no_ports:
            raise ValueError("OTHER flows must not have ports")
        return self


class FlowBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sensor_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    flows: List[FlowRecord] = Field(min_length=1, max_length=MAX_BATCH_SIZE)


class IngestResponse(BaseModel):
    batch_id: str
    accepted: int
