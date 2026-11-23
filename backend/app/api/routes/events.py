import asyncio
import json
from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session
from sse_starlette.sse import EventSourceResponse

from app.api.deps import get_current_user
from app.db.session import get_db
from app.models.entities import User
from app.services.case_access import get_authorized_case
from app.services.event_bus import event_bus


router = APIRouter(tags=["events"])


@router.get("/cases/{case_id}/stream")
@router.get("/cases/{case_id}/events")
async def stream_case_events(
    case_id: str,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Server-Sent Events (SSE) stream of live extraction, agent, and SIS updates."""
    get_authorized_case(db, case_id=case_id, user=current_user)
    queue = event_bus.subscribe(case_id)

    async def event_generator():
        try:
            yield {"event": "connected", "data": json.dumps({"case_id": case_id})}
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield {"event": msg["event"], "data": json.dumps(msg, default=str)}
                except asyncio.TimeoutError:
                    yield {"event": "heartbeat", "data": json.dumps({"case_id": case_id})}
        finally:
            event_bus.unsubscribe(case_id, queue)

    return EventSourceResponse(event_generator())

