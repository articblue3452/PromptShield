
import unittest
import json
import tempfile
from pathlib import Path

from PromptShield.monitoring.audit_logger import (
    AuditLogger,
    AuditStatus
)
TEST_SECRET_KEY = b"promptshield-test-secret-key-32-bytes!"

class TestAuditLogger(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

        self.secret_key = TEST_SECRET_KEY

        self.logger = AuditLogger(
            secret_key=self.secret_key,
            storage_path=Path(self.temp_dir.name) / "test_audit.jsonl"
        )
    def tearDown(self):
        self.temp_dir.cleanup()

    def test_log_allowed_event(self):
        event = self.logger.log_event(
            "luxion_agent",
            "read_document",
            "content-001",
            AuditStatus.ALLOWED,
            "All security checks passed."
        )

        self.assertEqual(event.status, AuditStatus.ALLOWED)
        self.assertEqual(self.logger.count_events(), 1)

    def test_detect_modified_event(self):
        self.logger.log_event(
            "agent_1",
            "read_document",
            "content_1",
            AuditStatus.ALLOWED,
            "Original reason"
        )

        # Read the saved audit record.
        path = self.logger.storage_path

        with path.open("r", encoding="utf-8") as file:
            data = json.loads(file.readline())

        # Modify the reason without updating the hash.
        data["reason"] = "Modified reason"

        with path.open("w", encoding="utf-8") as file:
            file.write(json.dumps(data) + "\n")

        # A new logger should detect the modification.
        with self.assertRaisesRegex(ValueError, "integrity verification failed"):
            AuditLogger(storage_path=path)

    def test_detect_deleted_event(self):
        for i in range(3):
            self.logger.log_event(
                "agent_1",
                "read_document",
                f"content_{i}",
                AuditStatus.ALLOWED,
                f"Event {i}"
            )

        path = self.logger.storage_path

        with path.open("r", encoding="utf-8") as file:
            lines = file.readlines()

        # Delete the second event.
        del lines[1]

        with path.open("w", encoding="utf-8") as file:
            file.writelines(lines)

        with self.assertRaisesRegex(ValueError, "integrity verification failed"):
            AuditLogger(storage_path=path)

    def test_detect_reordered_events(self):
        for i in range(3):
            self.logger.log_event(
                "agent_1",
                "read_document",
                f"content_{i}",
                AuditStatus.ALLOWED,
                f"Event {i}"
            )

        path = self.logger.storage_path

        with path.open("r", encoding="utf-8") as file:
            lines = file.readlines()

        # Swap the first and second events.
        lines[0], lines[1] = lines[1], lines[0]

        with path.open("w", encoding="utf-8") as file:
            file.writelines(lines)

        with self.assertRaisesRegex(ValueError, "integrity verification failed"):
            AuditLogger(storage_path=path)

    def test_log_denied_event(self):
        event = self.logger.log_event(
            "luxion_agent",
            "read_document",
            "content-002",
            AuditStatus.DENIED,
            "Insufficient capability."
        )

        self.assertEqual(event.status, AuditStatus.DENIED)

    def test_unique_event_ids(self):
        first = self.logger.log_event(
            "agent_1",
            "tool_1",
            "content_1",
            AuditStatus.ALLOWED,
            "Approved."
        )

        second = self.logger.log_event(
            "agent_1",
            "tool_2",
            "content_2",
            AuditStatus.DENIED,
            "Rejected."
        )

        self.assertNotEqual(first.event_id, second.event_id)

    def test_export_json(self):
        self.logger.log_event(
            "luxion_agent",
            "read_document",
            "content-001",
            AuditStatus.ALLOWED,
            "Approved."
        )

        exported = self.logger.export_json()
        parsed = json.loads(exported)

        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["status"], "allowed")

    def test_invalid_status(self):
        with self.assertRaises(TypeError):
            self.logger.log_event(
                "agent_1",
                "tool_1",
                "content_1",
                "allowed",
                "Approved."
            )

    def test_events_survive_logger_restart(self):
        # 1. Save an event using the first logger.
        original_event = self.logger.log_event(
            agent_id="agent_1",
            tool_name="read_document",
            content_id="content_123",
            status=AuditStatus.ALLOWED,
            reason="Tool executed successfully."
        )

        # 2. Remember the storage location.
        storage_path = self.logger.storage_path

        # 3. Simulate a restart by creating a new logger.
        del self.logger

        new_logger = AuditLogger(
            secret_key=self.secret_key,
            storage_path=storage_path
        )

        # 4. Verify that the previous event was recovered.
        events = new_logger.get_events()

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_id, original_event.event_id)
        self.assertEqual(events[0].agent_id, "agent_1")
        self.assertEqual(events[0].tool_name, "read_document")
        self.assertEqual(events[0].status, AuditStatus.ALLOWED)


if __name__ == "__main__":
    unittest.main(verbosity=2)
