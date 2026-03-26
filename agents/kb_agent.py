import re
import sys
from pathlib import Path

try:
    from rag.retriever import Retriever
except ModuleNotFoundError:
    sys.path.append(str(Path(__file__).resolve().parents[1]))
    from rag.retriever import Retriever


class KBAgent:
    def __init__(self) -> None:
        try:
            self.retriever = Retriever()
        except Exception as exc:
            raise RuntimeError(f"Failed to initialize Retriever: {exc}") from exc

    def query_playbook(self, alert_description: str) -> str:
        if not isinstance(alert_description, str) or not alert_description.strip():
            raise ValueError("alert_description must be a non-empty string.")
        try:
            return self.retriever.query(alert_description.strip())
        except Exception as exc:
            raise RuntimeError(f"Failed to query playbook content: {exc}") from exc

    def get_mitre_tactic(self, alert_description: str) -> str:
        if not isinstance(alert_description, str) or not alert_description.strip():
            raise ValueError("alert_description must be a non-empty string.")
        try:
            retrieved_text = self.retriever.query(alert_description.strip())
            match = re.search(
                r"MITRE\s+ATT&CK\s+Tactic:\s*([^\n\r]+)",
                retrieved_text,
                flags=re.IGNORECASE,
            )
            if not match:
                return "Unknown"
            tactic = match.group(1).strip()
            return tactic if tactic else "Unknown"
        except Exception as exc:
            raise RuntimeError(f"Failed to extract MITRE tactic: {exc}") from exc


if __name__ == "__main__":
    try:
        agent = KBAgent()
        description = "multiple failed SSH login attempts from external IP"
        playbook = agent.query_playbook(description)
        mitre_tactic = agent.get_mitre_tactic(description)
        print("Retrieved Playbook Content:")
        print(playbook)
        print("\nMITRE Tactic:")
        print(mitre_tactic)
    except Exception as error:
        print(f"Error: {error}")