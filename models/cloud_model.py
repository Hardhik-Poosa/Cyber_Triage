import os
import re

from groq import Groq
from dotenv import load_dotenv


class CloudModel:
    def __init__(self) -> None:
        load_dotenv()

        self.api_key = os.getenv("GROQ_API_KEY")

        self.mock_mode = self._should_use_mock()
        if self.mock_mode:
            self.client = None
            return

        if not self.api_key:
            raise ValueError(
                "GROQ_API_KEY is not set. Add it to your .env file."
            )

        self.client = Groq(api_key=self.api_key)

    def _should_use_mock(self) -> bool:
        mock_flag = os.getenv("USE_MOCK_APIS", "false").strip().lower() in {"1", "true", "yes"}
        dummy_key = bool(self.api_key) and self.api_key.strip().lower().startswith("dummy")
        return mock_flag or dummy_key

    def _mock_response(self, prompt: str) -> str:
        alert_type_match = re.search(r"Alert Type:\s*(.+)", prompt)
        alert_type = alert_type_match.group(1).strip() if alert_type_match else "unknown"

        severity = "High" if "brute_force" in alert_type or "malware" in alert_type else "Medium"
        tactic = "Credential Access (T1110)" if "brute_force" in alert_type else "Unknown"

        return (
            f"Severity: {severity}\n"
            f"MITRE Tactic: {tactic}\n"
            "Summary: Mock mode is enabled, so this report was synthesized without external cloud APIs. "
            "Correlated logs and threat-intel placeholders indicate suspicious behavior that should be validated.\n"
            "Recommended Actions:\n"
            "1. Block or rate-limit the source IP at perimeter controls.\n"
            "2. Reset potentially impacted credentials and enforce MFA.\n"
            "3. Review host/network logs for follow-on activity and isolate impacted systems if needed."
        )

    def query(self, prompt: str) -> str:
        if self.mock_mode:
            return self._mock_response(prompt)

        try:
            response = self.client.chat.completions.create(
                model="llama-3.3-70b-versatile",
                max_tokens=1024,
                messages=[{"role": "user", "content": prompt}],
            )

            if not response.choices:
                raise RuntimeError("Groq returned an empty response.")

            message_content = response.choices[0].message.content
            if not isinstance(message_content, str) or not message_content.strip():
                raise RuntimeError("Groq response did not contain valid text content.")

            return message_content.strip()

        except ValueError as exc:
            raise RuntimeError(
                "Invalid request to Groq API. Check your prompt and parameters."
            ) from exc
        except ConnectionError as exc:
            raise ConnectionError(
                "Failed to connect to Groq API. Check your internet connection."
            ) from exc
        except Exception as exc:
            raise RuntimeError(f"Unexpected error while querying Groq: {exc}") from exc


if __name__ == "__main__":
    try:
        model = CloudModel()
        result = model.query("What is SQL injection?")
        print(result)
    except Exception as error:
        print(f"Error: {error}")
