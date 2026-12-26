
import unittest

from PromptShield.authorization.capabilities import Capability
from PromptShield.authorization.policy_engine import (
    CapabilityPolicyEngine,
    AuthorizationStatus
)


class TestCapabilityPolicyEngine(unittest.TestCase):

    def setUp(self):
        self.engine = CapabilityPolicyEngine()
        self.agent_id = "luxion_agent"

        # Application explicitly grants this permission.
        self.engine.grant(
            self.agent_id,
            Capability.READ_PUBLIC_DOCS
        )

    def test_granted_permission_is_allowed(self):
        result = self.engine.authorize(
            self.agent_id,
            Capability.READ_PUBLIC_DOCS
        )

        self.assertEqual(
            result.status,
            AuthorizationStatus.ALLOW
        )

    def test_ungranted_permission_is_denied(self):
        result = self.engine.authorize(
            self.agent_id,
            Capability.EXECUTE_SHELL
        )

        self.assertEqual(
            result.status,
            AuthorizationStatus.DENY
        )

    def test_unknown_agent_is_denied(self):
        result = self.engine.authorize(
            "unknown_agent",
            Capability.READ_PUBLIC_DOCS
        )

        self.assertEqual(
            result.status,
            AuthorizationStatus.DENY
        )

    def test_revoked_permission_is_denied(self):
        self.engine.revoke(
            self.agent_id,
            Capability.READ_PUBLIC_DOCS
        )

        result = self.engine.authorize(
            self.agent_id,
            Capability.READ_PUBLIC_DOCS
        )

        self.assertEqual(
            result.status,
            AuthorizationStatus.DENY
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
