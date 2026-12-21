"""
FastAPI application that receives flow telemetry from network sensors.

Endpoints:
    GET  /health      liveness check (no authentication)
    POST /v1/flows    submit a batch of flow records (requires X-API-Key)
"""

import os
import secrets
import uuid
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, status

from netsentry.ingestion.schemas import FlowBatch, IngestResponse
from netsentry.ingestion.sink import FlowSink, InMemoryFlowSink

API_KEY_ENV = "NETSENTRY_API_KEY"
MIN_API_KEY_LENGTH = 16


def create_app(api_key: Optional[str] = None, sink: Optional[FlowSink] = None) -> FastAPI:
    """
    Build the ingestion API.

    The API key comes from `api_key` or the NETSENTRY_API_KEY environment
    variable. The app refuses to start without one, so ingestion is never
    accidentally left open.
    """

    api_key = api_key or os.environ.get(API_KEY_ENV)
    if not api_key:
        raise RuntimeError(f"{API_KEY_ENV} must be set to start the ingestion API")
    if len(api_key) < MIN_API_KEY_LENGTH:
        raise RuntimeError(f"{API_KEY_ENV} must be at least {MIN_API_KEY_LENGTH} characters")

    expected_key = api_key.encode()
    sink = sink if sink is not None else InMemoryFlowSink()

    app = FastAPI(title="NETSENTRY Ingestion API", version="0.1.0")
    app.state.sink = sink

    def require_api_key(x_api_key: Optional[str] = Header(default=None)) -> None:
        if x_api_key is None or not secrets.compare_digest(x_api_key.encode(), expected_key):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="invalid or missing API key",
                headers={"WWW-Authenticate": "ApiKey"},
            )

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.post(
        "/v1/flows",
        status_code=status.HTTP_202_ACCEPTED,
        response_model=IngestResponse,
        dependencies=[Depends(require_api_key)],
    )
    def ingest_flows(batch: FlowBatch) -> IngestResponse:
        batch_id = str(uuid.uuid4())
        flows = [flow.model_dump(mode="json") for flow in batch.flows]
        sink.publish(batch_id, batch.sensor_id, flows)
        return IngestResponse(batch_id=batch_id, accepted=len(flows))

    return app
