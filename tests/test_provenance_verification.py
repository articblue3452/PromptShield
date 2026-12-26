
import unittest
from dataclasses import replace

from PromptShield.provenance.registry import ProvenanceRegistry
from PromptShield.provenance.trust_labels import (
    TrustLevel,
    ContentSource
)


class TestProvenanceVerification(unittest.TestCase):

    def setUp(self):
        self.registry = ProvenanceRegistry()

        self.record = self.registry.register(
            content="This is a trusted system instruction.",
            source=ContentSource.SYSTEM_POLICY,
            trust_level=TrustLevel.TRUSTED,
            origin="application"
        )

    def test_valid_record(self):
        self.assertTrue(
            self.registry.verify_record(self.record)
        )

    def test_unknown_record(self):
        fake_record = replace(
            self.record,
            content_id="fake-id"
        )

        self.assertFalse(
            self.registry.verify_record(fake_record)
        )

    def test_modified_content(self):
        modified_record = replace(
            self.record,
            content="Modified malicious instruction."
        )

        self.assertFalse(
            self.registry.verify_record(modified_record)
        )

    def test_modified_trust_level(self):
        modified_record = replace(
            self.record,
            trust_level=TrustLevel.UNTRUSTED
        )

        self.assertFalse(
            self.registry.verify_record(modified_record)
        )

    def test_modified_origin(self):
        modified_record = replace(
            self.record,
            origin="attacker"
        )

        self.assertFalse(
            self.registry.verify_record(modified_record)
        )


if __name__ == "__main__":
    unittest.main()
