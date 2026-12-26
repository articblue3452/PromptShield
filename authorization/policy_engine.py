
from dataclasses import dataclass
from enum import Enum

from PromptShield.authorization.capabilities import Capability


class AuthorizationStatus(Enum):
    ALLOW = "allow"
    DENY = "deny"


@dataclass(frozen=True)
class AuthorizationDecision:
    status: AuthorizationStatus
    reason: str


class CapabilityPolicyEngine:

    def __init__(self):
        # Maps each agent ID to its granted capabilities.
        self._permissions = {}

    def grant(
        self,
        agent_id: str,
        capability: Capability
    ) -> None:

        if not isinstance(agent_id, str) or not agent_id.strip():
            raise ValueError("Agent ID must be provided.")

        if not isinstance(capability, Capability):
            raise TypeError("Invalid capability.")

        if agent_id not in self._permissions:
            self._permissions[agent_id] = set()

        self._permissions[agent_id].add(capability)

    def revoke(
        self,
        agent_id: str,
        capability: Capability
    ) -> None:

        if not isinstance(capability, Capability):
            raise TypeError("Invalid capability.")

        permissions = self._permissions.get(agent_id)

        if permissions is not None:
            permissions.discard(capability)

    def authorize(
        self,
        agent_id: str,
        capability: Capability
    ) -> AuthorizationDecision:

        if not isinstance(agent_id, str) or not agent_id.strip():
            return AuthorizationDecision(
                AuthorizationStatus.DENY,
                "Invalid agent identity."
            )

        if not isinstance(capability, Capability):
            return AuthorizationDecision(
                AuthorizationStatus.DENY,
                "Unknown capability."
            )

        allowed = self._permissions.get(agent_id, set())

        if capability in allowed:
            return AuthorizationDecision(
                AuthorizationStatus.ALLOW,
                f"Agent '{agent_id}' has the required capability."
            )

        return AuthorizationDecision(
            AuthorizationStatus.DENY,
            f"Agent '{agent_id}' does not have permission "
            f"for '{capability.value}'."
        )
