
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

from PromptShield.monitoring.audit_logger import (
    AuditLogger,
    AuditStatus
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
            registry: ProvenanceRegistry,
            audit_logger: AuditLogger
    ):
        self.trust_engine = trust_engine
        self.capability_engine = capability_engine
        self.registry = registry
        self.audit_logger = audit_logger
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

    def _finish_request(
            self,
            agent_id: str,
            record: ContentRecord,
            tool_name: str,
            status: AuditStatus,
            reason: str,
            output=None
    ) -> ToolExecutionResult:

        self.audit_logger.log_event(
            agent_id=agent_id,
            tool_name=tool_name,
            content_id=getattr(record, "content_id", "unknown"),
            status=status,
            reason=reason
        )

        return ToolExecutionResult(
            status == AuditStatus.ALLOWED,
            output,
            reason
        )

    def execute(
            self,
            agent_id: str,
            record: ContentRecord,
            tool_name: str,
            *args,
            **kwargs
    ) -> ToolExecutionResult:

        # 1. Verify provenance
        if not self.registry.verify_record(record):
            return self._finish_request(
                agent_id,
                record,
                tool_name,
                AuditStatus.DENIED,
                "Content record is not verified or has been modified."
            )

        # 2. Find the registered tool
        tool = self._tools.get(tool_name)

        if tool is None:
            return self._finish_request(
                agent_id,
                record,
                tool_name,
                AuditStatus.DENIED,
                "Tool is not registered."
            )

        capability, function, validator = tool

        # 3. Check trust boundary
        trust_decision = self.trust_engine.evaluate(
            record,
            Operation.REQUEST_TOOL_EXECUTION
        )

        if trust_decision.status != DecisionStatus.ALLOW:
            return self._finish_request(
                agent_id,
                record,
                tool_name,
                AuditStatus.DENIED,
                trust_decision.reason
            )

        # 4. Check agent capability
        permission = self.capability_engine.authorize(
            agent_id,
            capability
        )

        if permission.status != AuthorizationStatus.ALLOW:
            return self._finish_request(
                agent_id,
                record,
                tool_name,
                AuditStatus.DENIED,
                permission.reason
            )

        # 5. Validate arguments
        if validator is not None:
            try:
                valid = validator(*args, **kwargs)
            except Exception as error:
                return self._finish_request(
                    agent_id,
                    record,
                    tool_name,
                    AuditStatus.ERROR,
                    f"Argument validator failed: {type(error).__name__}"
                )

            if valid is not True:
                return self._finish_request(
                    agent_id,
                    record,
                    tool_name,
                    AuditStatus.DENIED,
                    "Tool arguments failed validation."
                )

        # 6. Execute tool
        try:
            output = function(*args, **kwargs)

        except Exception as error:
            return self._finish_request(
                agent_id,
                record,
                tool_name,
                AuditStatus.ERROR,
                f"Tool execution failed: {type(error).__name__}"
            )

        # 7. Record successful execution
        return self._finish_request(
            agent_id,
            record,
            tool_name,
            AuditStatus.ALLOWED,
            "Tool executed successfully.",
            output
        )
