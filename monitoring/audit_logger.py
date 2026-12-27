
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from enum import Enum
from uuid import uuid4
import json


class AuditStatus(Enum):
    ALLOWED = "allowed"
    DENIED = "denied"
    ERROR = "error"


@dataclass(frozen=True)
class AuditEvent:
    event_id: str
    timestamp: str
    agent_id: str
    tool_name: str
    content_id: str
    status: AuditStatus
    reason: str


class AuditLogger:

    def __init__(self):
        self._events = []

    def log_event(
        self,
        agent_id: str,
        tool_name: str,
        content_id: str,
        status: AuditStatus,
        reason: str
    ) -> AuditEvent:

        if not isinstance(status, AuditStatus):
            raise TypeError("Invalid audit status.")

        event = AuditEvent(
            event_id=str(uuid4()),
            timestamp=datetime.now(timezone.utc).isoformat(),
            agent_id=agent_id,
            tool_name=tool_name,
            content_id=content_id,
            status=status,
            reason=reason
        )

        self._events.append(event)

        return event

    def get_events(self):
        return list(self._events)

    def count_events(self):
        return len(self._events)

    def export_json(self):
        events = []

        for event in self._events:
            event_data = asdict(event)
            event_data["status"] = event.status.value
            events.append(event_data)

        return json.dumps(events, indent=4)
