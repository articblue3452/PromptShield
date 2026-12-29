
import json
import urllib.request
import urllib.error

from PromptShield.llm.base import LLMProvider


class OllamaConnectionError(Exception):
    """Raised when Ollama cannot be reached."""


class OllamaResponseError(Exception):
    """Raised when Ollama returns an invalid response."""


class OllamaProvider(LLMProvider):

    def __init__(
        self,
        model: str = "llama3",
        base_url: str = "http://localhost:11434",
        timeout: int = 120
    ):
        if not isinstance(model, str) or not model.strip():
            raise ValueError("Model name must be provided.")

        if not isinstance(base_url, str) or not base_url.strip():
            raise ValueError("Base URL must be provided.")

        if not isinstance(timeout, int) or timeout <= 0:
            raise ValueError("Timeout must be a positive integer.")

        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def generate(self, prompt: str, system_prompt=None) -> str:

        if not isinstance(prompt, str) or not prompt.strip():
            raise ValueError("Prompt must be a non-empty string.")

        if system_prompt is not None:
            if not isinstance(system_prompt, str):
                raise TypeError("System prompt must be a string.")
            if not system_prompt.strip():
                raise ValueError("System prompt cannot be empty.")

        messages = []

        if system_prompt is not None:
            messages.append({
                "role": "system",
                "content": system_prompt
            })

        messages.append({
            "role": "user",
            "content": prompt
        })

        payload = {
            "model": self.model,
            "messages": messages,
            "stream": False
        }

        request = urllib.request.Request(
            url=f"{self.base_url}/api/chat",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST"
        )

        try:
            with urllib.request.urlopen(
                request,
                timeout=self.timeout
            ) as response:

                response_data = json.loads(
                    response.read().decode("utf-8")
                )

        except urllib.error.HTTPError as error:
            raise OllamaConnectionError(
                f"Ollama returned HTTP error: {error.code}"
            ) from error

        except (urllib.error.URLError, TimeoutError, OSError) as error:
            raise OllamaConnectionError(
                f"Could not connect to Ollama: {error}"
            ) from error

        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise OllamaResponseError(
                "Ollama returned invalid JSON."
            ) from error

        if not isinstance(response_data, dict):
            raise OllamaResponseError(
                "Ollama response must be a JSON object."
            )

        message = response_data.get("message")

        if not isinstance(message, dict):
            raise OllamaResponseError(
                "Ollama response does not contain a valid message."
            )

        content = message.get("content")

        if not isinstance(content, str):
            raise OllamaResponseError(
                "Ollama response does not contain text content."
            )

        return content
