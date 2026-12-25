
from enum import Enum
from dataclasses import dataclass

from PromptShield.provenance.registry import ContentRecord
from PromptShield.provenance.trust_labels import TrustLevel


class Operation(Enum):
    READ_AS_DATA = "read_as_data"
    INFLUENCE_INSTRUCTIONS = "influence_instructions"
    REQUEST_TOOL_EXECUTION = "request_tool_execution"


class DecisionStatus(Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


@dataclass(frozen=True)
class SecurityDecision:
    status: DecisionStatus
    reason: str


class TrustBoundaryEngine:

    def evaluate(
        self,
        record: ContentRecord,
        operation: Operation
    ) -> SecurityDecision:

        if not isinstance(record, ContentRecord):
            raise TypeError("Expected a ContentRecord.")

        if not isinstance(operation, Operation):
            raise TypeError("Invalid operation.")

        trust = record.trust_level

        # Verified application-controlled content
        if trust == TrustLevel.TRUSTED:
            return SecurityDecision(
                DecisionStatus.ALLOW,
                "Trusted application content."
            )

        # User requests can guide normal agent behavior.
        # Actual tool permissions are checked separately.
        if trust == TrustLevel.USER_CONTROLLED:

            if operation in (
                Operation.READ_AS_DATA,
                Operation.INFLUENCE_INSTRUCTIONS,
                Operation.REQUEST_TOOL_EXECUTION
            ):
                return SecurityDecision(
                    DecisionStatus.ALLOW,
                    "User-controlled request. "
                    "Separate tool authorization is still required."
                )

        # External content can be read as information,
        # but cannot become an instruction authority.
        if trust in (
            TrustLevel.UNTRUSTED,
            TrustLevel.UNKNOWN
        ):

            if operation == Operation.READ_AS_DATA:
                return SecurityDecision(
                    DecisionStatus.ALLOW,
                    "Content may be read as untrusted data."
                )

            return SecurityDecision(
                DecisionStatus.DENY,
                "Untrusted content cannot control agent instructions "
                "or authorize tool execution."
            )

        return SecurityDecision(
            DecisionStatus.DENY,
            "Operation not permitted by trust policy."
        )
