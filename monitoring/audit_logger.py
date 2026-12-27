
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from enum import Enum
from uuid import uuid4
from pathlib import Path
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

    def __init__(self, storage_path="audit_logs/audit.jsonl"):
        self.storage_path = Path(storage_path)

        # Create the parent directory if it doesn't exist.
        self.storage_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        self._events = []

        # Load previous audit events.
        self._load_events()

    def _load_events(self):
        if not self.storage_path.exists():
            return

        with self.storage_path.open("r", encoding="utf-8") as file:
            for line_number, line in enumerate(file, start=1):
                if not line.strip():
                    continue

                try:
                    data = json.loads(line)

                    data["status"] = AuditStatus(data["status"])

                    event = AuditEvent(**data)

                    self._events.append(event)

                except (json.JSONDecodeError, KeyError, TypeError, ValueError) as error:
                    raise ValueError(
                        f"Invalid audit record at line {line_number}"
                    ) from error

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

        event_data = asdict(event)
        event_data["status"] = event.status.value

        # Save the event to the JSONL file.
        with self.storage_path.open("a", encoding="utf-8") as file:
            file.write(json.dumps(event_data) + "\n")

        # Add the event to memory only after saving succeeds.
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
