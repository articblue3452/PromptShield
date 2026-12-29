
import unittest

from PromptShield.llm.base import LLMProvider


class TestLLMProvider(unittest.TestCase):

    def test_cannot_create_base_provider(self):
        with self.assertRaises(TypeError):
            LLMProvider()

    def test_custom_provider_can_be_created(self):

        class DummyProvider(LLMProvider):

            def generate(self, prompt, system_prompt=None):
                return "Test response"

        provider = DummyProvider()

        response = provider.generate("Hello")

        self.assertEqual(response, "Test response")


if __name__ == "__main__":
    unittest.main(verbosity=2)
