
import unittest

from PromptShield.llm.ollama_provider import (
    OllamaProvider,
    OllamaConnectionError
)


class TestOllamaProvider(unittest.TestCase):

    def setUp(self):
        self.provider = OllamaProvider(
            model="llama3",
            base_url="http://localhost:11434"
        )

    def test_model_generation(self):

        response = self.provider.generate(
            prompt="What is prompt injection?",
            system_prompt="Answer in simple English."
        )

        self.assertIsInstance(response, str)
        self.assertTrue(response.strip())

        print("\nLlama 3 response:")
        print(response)

    def test_empty_prompt_is_rejected(self):

        with self.assertRaises(ValueError):
            self.provider.generate("")

    def test_invalid_system_prompt_is_rejected(self):

        with self.assertRaises(TypeError):
            self.provider.generate(
                "Hello",
                system_prompt=123
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
