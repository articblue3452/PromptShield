
from dataclasses import dataclass
from typing import Any, Callable, Optional

from PromptShield.authorization.capabilities import Capability

from PromptShield.authorization.policy_engine import (
    CapabilityPolicyEngine,
    AuthorizationStatus
)

from PromptShield.core.decision import (
    TrustBoundaryEngine,
    Operation,
    DecisionStatus
)

from PromptShield.provenance.registry import (
    ContentRecord,
    ProvenanceRegistry
)


@dataclass(frozen=True)
class ToolExecutionResult:
    executed: bool
    output: Optional[Any]
    reason: str


class SecureToolGateway:

    def __init__(
            self,
            trust_engine: TrustBoundaryEngine,
            capability_engine: CapabilityPolicyEngine,
            registry: ProvenanceRegistry
    ):
        self.trust_engine = trust_engine
        self.capability_engine = capability_engine
        self.registry = registry
        self._tools = {}

    def register_tool(
            self,
            tool_name: str,
            capability: Capability,
            function: Callable,
            validator: Optional[Callable] = None
    ) -> None:

        if not isinstance(tool_name, str) or not tool_name.strip():
            raise ValueError("Tool name must be provided.")

        if not isinstance(capability, Capability):
            raise TypeError("Invalid capability.")

        if not callable(function):
            raise TypeError("Tool must be callable.")

        if validator is not None and not callable(validator):
            raise TypeError("Validator must be callable.")

        if tool_name in self._tools:
            raise ValueError("Tool is already registered.")

        self._tools[tool_name] = (
            capability,
            function,
            validator
        )

    def execute(self, agent_id: str, record: ContentRecord, tool_name: str, *args, **kwargs) -> ToolExecutionResult:

        # Step 1: Verify content provenance
        if not self.registry.verify_record(record):
            return ToolExecutionResult(
                False,
                None,
                "Content record is not verified or has been modified."
            )

        # Step 2: Find registered tool
        tool = self._tools.get(tool_name)

        if tool is None:
            return ToolExecutionResult(
                False, None, "Tool is not registered."
            )

        capability, function, validator = tool

        # Step 3: Check trust boundary
        trust_decision = self.trust_engine.evaluate(
            record, Operation.REQUEST_TOOL_EXECUTION
        )

        if trust_decision.status != DecisionStatus.ALLOW:
            return ToolExecutionResult(
                False, None, trust_decision.reason
            )

        # Step 4: Check agent capability
        permission = self.capability_engine.authorize(
            agent_id, capability
        )

        if permission.status != AuthorizationStatus.ALLOW:
            return ToolExecutionResult(
                False, None, permission.reason
            )
        # Step 5: Validate tool arguments
        if validator is not None:
            try:
                valid = validator(*args, **kwargs)
            except (TypeError, ValueError):
                valid = False

            if valid is not True:
                return ToolExecutionResult(
                    False,
                    None,
                    "Tool arguments failed validation."
                )
        # Step 6: Execute tool
        output = function(*args, **kwargs)

        return ToolExecutionResult(
            True, output, "Tool executed successfully."
        )