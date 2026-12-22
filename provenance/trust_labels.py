
from enum import Enum


class TrustLevel(Enum):
    TRUSTED = "trusted"
    USER_CONTROLLED = "user_controlled"
    UNTRUSTED = "untrusted"
    UNKNOWN = "unknown"


class ContentSource(Enum):
    SYSTEM_POLICY = "system_policy"
    USER_PROMPT = "user_prompt"
    RETRIEVED_DOCUMENT = "retrieved_document"
    TOOL_OUTPUT = "tool_output"
    AGENT_MEMORY = "agent_memory"
