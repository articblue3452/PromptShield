
import unittest

from PromptShield.monitoring.audit_integrity import (
    create_hmac,
    verify_hmac
)


class TestAuditIntegrity(unittest.TestCase):

    def setUp(self):
        self.secret_key = b"promptshield-test-key-1234567890"

        self.event_data = {
            "event_id": "event_123",
            "agent_id": "agent_1",
            "tool_name": "read_document",
            "status": "allowed",
            "reason": "Tool executed successfully."
        }

    def test_hmac_generation(self):
        result = create_hmac(
            self.event_data,
            self.secret_key
        )

        self.assertEqual(len(result), 64)

    def test_valid_hmac_verification(self):
        signature = create_hmac(
            self.event_data,
            self.secret_key
        )

        self.assertTrue(
            verify_hmac(
                self.event_data,
                self.secret_key,
                signature
            )
        )

    def test_modified_event_fails_verification(self):
        signature = create_hmac(
            self.event_data,
            self.secret_key
        )

        modified_event = dict(self.event_data)
        modified_event["reason"] = "Modified reason"

        self.assertFalse(
            verify_hmac(
                modified_event,
                self.secret_key,
                signature
            )
        )

    def test_wrong_key_fails_verification(self):
        signature = create_hmac(
            self.event_data,
            self.secret_key
        )

        wrong_key = b"completely-different-test-key-123456789"

        self.assertFalse(
            verify_hmac(
                self.event_data,
                wrong_key,
                signature
            )
        )

    def test_short_key_rejected(self):
        with self.assertRaises(ValueError):
            create_hmac(
                self.event_data,
                b"short"
            )


if __name__ == "__main__":
    unittest.main()
