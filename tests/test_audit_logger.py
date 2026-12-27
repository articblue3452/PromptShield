
import unittest
import json

from PromptShield.monitoring.audit_logger import (
    AuditLogger,
    AuditStatus
)


class TestAuditLogger(unittest.TestCase):

    def setUp(self):
        self.logger = AuditLogger()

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
