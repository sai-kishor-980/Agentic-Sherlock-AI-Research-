import asyncio
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any


class CaseEventBus:
    """Thread-safe in-process pub/sub bus for real-time SSE job & investigation telemetry."""

    def __init__(self) -> None:
        self._subscribers: dict[str, list[tuple[asyncio.AbstractEventLoop, asyncio.Queue]]] = defaultdict(list)

    def subscribe(self, case_id: str) -> asyncio.Queue:
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue = asyncio.Queue(maxsize=256)
        self._subscribers[case_id].append((loop, queue))
        return queue

    def unsubscribe(self, case_id: str, queue: asyncio.Queue) -> None:
        subs = self._subscribers.get(case_id, [])
        self._subscribers[case_id] = [(lp, q) for lp, q in subs if q is not queue]

    def publish(self, case_id: str, event_type: str | dict[str, Any], data: Any = None) -> None:
        if isinstance(event_type, dict) and data is None:
            data = event_type
            event_type = str(data.get("event") or data.get("type") or "message")
        payload = {
            "event": str(event_type),
            "case_id": case_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "data": data if isinstance(data, dict) else {"payload": data},
        }
        for loop, queue in list(self._subscribers.get(case_id, [])):
            try:
                loop.call_soon_threadsafe(queue.put_nowait, payload)
            except Exception:
                pass


event_bus = CaseEventBus()

