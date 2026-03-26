import os

from dotenv import load_dotenv
from ollama import Client, ResponseError


class LocalModel:
	def __init__(self) -> None:
		load_dotenv()

		self.base_url = os.getenv("OLLAMA_BASE_URL")
		self.mock_mode = os.getenv("USE_MOCK_APIS", "false").strip().lower() in {"1", "true", "yes"}

		if self.mock_mode:
			self.client = None
			if not self.base_url:
				self.base_url = "http://localhost:11434"
			return

		if not self.base_url:
			raise ValueError(
				"OLLAMA_BASE_URL is not set. Add it to your .env file, for example: "
				"OLLAMA_BASE_URL=http://localhost:11434"
			)

		self.client = Client(host=self.base_url)

		try:
			self.client.list()
		except Exception as exc:
			raise ConnectionError(
				f"Failed to connect to Ollama at {self.base_url}. "
				"Make sure Ollama is running and the URL is correct."
			) from exc

	def query(self, prompt: str) -> str:
		if self.mock_mode:
			return (
				"Mock local analysis: source activity appears suspicious based on repeated authentication behavior "
				"and multi-host access patterns. Recommended containment includes credential resets, IP blocking, "
				"and host-level inspection for persistence."
			)

		try:
			response = self.client.generate(model="mistral", prompt=prompt)
			response_text = response.response
			if not isinstance(response_text, str):
				raise RuntimeError("Ollama returned an unexpected response format.")
			return response_text
		except ResponseError as exc:
			raise RuntimeError(f"Ollama API error while querying model 'mistral': {exc}") from exc
		except Exception as exc:
			raise ConnectionError(
				f"Unable to query Ollama at {self.base_url}. "
				"Check that the Ollama service is reachable."
			) from exc


if __name__ == "__main__":
	try:
		model = LocalModel()
		result = model.query("What is a brute force attack?")
		print(result)
	except Exception as error:
		print(f"Error: {error}")
