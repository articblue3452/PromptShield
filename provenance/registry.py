
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from uuid import uuid4

from PromptShield.provenance.trust_labels import (
    TrustLevel,
    ContentSource
)


@dataclass(frozen=True)
class ContentRecord:
    content_id: str
    content: str
    source: ContentSource
    trust_level: TrustLevel
    origin: str
    content_hash: str
    created_at: str


class ProvenanceRegistry:

    def __init__(self):
        self._records = {}

    def register(
        self,
        content: str,
        source: ContentSource,
        trust_level: TrustLevel,
        origin: str
    ) -> ContentRecord:

        if not isinstance(content, str):
            raise TypeError("Content must be a string.")

        if not content.strip():
            raise ValueError("Content cannot be empty.")

        if not isinstance(source, ContentSource):
            raise TypeError("Invalid content source.")

        if not isinstance(trust_level, TrustLevel):
            raise TypeError("Invalid trust level.")

        if not isinstance(origin, str) or not origin.strip():
            raise ValueError("Origin must be provided.")

        content_hash = sha256(
            content.encode("utf-8")
        ).hexdigest()

        record = ContentRecord(
            content_id=str(uuid4()),
            content=content,
            source=source,
            trust_level=trust_level,
            origin=origin,
            content_hash=content_hash,
            created_at=datetime.now(timezone.utc).isoformat()
        )

        self._records[record.content_id] = record

        return record

    def get(self, content_id: str):
        return self._records.get(content_id)

    def get_all(self):
        return list(self._records.values())

    def count(self):
        return len(self._records)

    def verify_integrity(self, content_id: str) -> bool:
        record = self.get(content_id)

        if record is None:
            return False

        current_hash = sha256(
            record.content.encode("utf-8")
        ).hexdigest()

        return current_hash == record.content_hash

    def verify_record(self, record: ContentRecord) -> bool:
        if not isinstance(record, ContentRecord):
            return False

        stored_record = self._records.get(record.content_id)

        if stored_record is None:
            return False

        if stored_record != record:
            return False

        return self.verify_integrity(record.content_id)