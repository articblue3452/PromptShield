
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from enum import Enum
from uuid import uuid4
from pathlib import Path
from hashlib import sha256
import json


GENESIS_HASH = "GENESIS"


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
    previous_hash: str
    event_hash: str


class AuditLogger:

    def __init__(self, storage_path="audit_logs/audit_chain.jsonl"):
        self.storage_path = Path(storage_path)

        self.storage_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        self._events = []

        self._load_events()

    def _create_hash(self, event_data):
        # Do not include the event_hash itself in its calculation.
        data = dict(event_data)
        data.pop("event_hash", None)

        # Convert the data into a consistent JSON representation.
        canonical_data = json.dumps(
            data,
            sort_keys=True,
            separators=(",", ":")
        )

        return sha256(canonical_data.encode("utf-8")).hexdigest()

    def _load_events(self):
        if not self.storage_path.exists():
            return

        expected_previous_hash = GENESIS_HASH

        with self.storage_path.open("r", encoding="utf-8") as file:

            for line_number, line in enumerate(file, start=1):

                if not line.strip():
                    continue

                try:
                    data = json.loads(line)

                    data["status"] = AuditStatus(data["status"])

                    event = AuditEvent(**data)

                    # Check the connection to the previous event.
                    if event.previous_hash != expected_previous_hash:
                        raise ValueError("Previous hash mismatch.")

                    # Recalculate the current event hash.
                    event_data = asdict(event)
                    event_data["status"] = event.status.value

                    calculated_hash = self._create_hash(event_data)

                    if calculated_hash != event.event_hash:
                        raise ValueError("Event hash mismatch.")

                    self._events.append(event)

                    expected_previous_hash = event.event_hash

                except (json.JSONDecodeError, KeyError, TypeError, ValueError) as error:
                    raise ValueError(
                        f"Audit integrity verification failed at line {line_number}."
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

        previous_hash = (
            self._events[-1].event_hash
            if self._events
            else GENESIS_HASH
        )

        event_data = {
            "event_id": str(uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "agent_id": agent_id,
            "tool_name": tool_name,
            "content_id": content_id,
            "status": status.value,
            "reason": reason,
            "previous_hash": previous_hash
        }

        event_hash = self._create_hash(event_data)

        event = AuditEvent(
            **{
                **event_data,
                "status": status,
                "event_hash": event_hash
            }
        )

        # Save the event to disk.
        saved_data = asdict(event)
        saved_data["status"] = event.status.value

        with self.storage_path.open("a", encoding="utf-8") as file:
            file.write(json.dumps(saved_data) + "\n")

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
