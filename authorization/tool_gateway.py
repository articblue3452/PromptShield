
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

from PromptShield.provenance.registry import ContentRecord


@dataclass(frozen=True)
class ToolExecutionResult:
    executed: bool
    output: Optional[Any]
    reason: str


class SecureToolGateway:

    def __init__(
        self,
        trust_engine: TrustBoundaryEngine,
        capability_engine: CapabilityPolicyEngine
    ):
        self.trust_engine = trust_engine
        self.capability_engine = capability_engine

        # Tool names map to their required capability and function.
        self._tools = {}

    def register_tool(
        self,
        tool_name: str,
        capability: Capability,
        function: Callable
    ) -> None:

        if not isinstance(tool_name, str) or not tool_name.strip():
            raise ValueError("Tool name must be provided.")

        if not isinstance(capability, Capability):
            raise TypeError("Invalid capability.")

        if not callable(function):
            raise TypeError("Tool must be callable.")

        if tool_name in self._tools:
            raise ValueError("Tool is already registered.")

        self._tools[tool_name] = (capability, function)

    def execute(
        self,
        agent_id: str,
        record: ContentRecord,
        tool_name: str,
        *args,
        **kwargs
    ) -> ToolExecutionResult:

        # 1. Check whether the tool exists.
        tool = self._tools.get(tool_name)

        if tool is None:
            return ToolExecutionResult(
                False,
                None,
                "Tool is not registered."
            )

        capability, function = tool

        # 2. Check the trust boundary.
        trust_decision = self.trust_engine.evaluate(
            record,
            Operation.REQUEST_TOOL_EXECUTION
        )

        if trust_decision.status != DecisionStatus.ALLOW:
            return ToolExecutionResult(
                False,
                None,
                trust_decision.reason
            )

        # 3. Check the agent's capability.
        permission = self.capability_engine.authorize(
            agent_id,
            capability
        )

        if permission.status != AuthorizationStatus.ALLOW:
            return ToolExecutionResult(
                False,
                None,
                permission.reason
            )

        # 4. Execute only after both checks pass.
        output = function(*args, **kwargs)

        return ToolExecutionResult(
            True,
            output,
            "Tool executed successfully."
        )
