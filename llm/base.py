
from abc import ABC, abstractmethod
from typing import Optional


class LLMProvider(ABC):
    """
    Base interface for all LLM providers.

    Every LLM provider used by PromptShield
    must implement the generate() method.
    """

    @abstractmethod
    def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None
    ) -> str:
        """
        Generate a response from an LLM.

        Args:
            prompt: User input or task.
            system_prompt: Optional system instructions.

        Returns:
            Generated text response.
        """
        pass
