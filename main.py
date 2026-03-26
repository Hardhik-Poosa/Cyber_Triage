import json
import sys
from pathlib import Path
from typing import Any, Dict, List

from agents.orchestrator import Orchestrator


def _load_json_file(file_path: Path) -> Any:
	try:
		with file_path.open("r", encoding="utf-8") as file:
			return json.load(file)
	except FileNotFoundError as exc:
		raise FileNotFoundError(f"Required file not found: {file_path}") from exc
	except json.JSONDecodeError as exc:
		raise ValueError(f"Invalid JSON format in file: {file_path}") from exc
	except OSError as exc:
		raise RuntimeError(f"Failed to read file {file_path}: {exc}") from exc


def run_triage_pipeline() -> None:
	base_dir = Path(__file__).resolve().parent
	alerts_path = base_dir / "data" / "mock_alerts.json"
	logs_path = base_dir / "data" / "mock_logs.json"

	try:
		alerts_data = _load_json_file(alerts_path)
		logs_data = _load_json_file(logs_path)
	except Exception as exc:
		print(f"Error loading input data: {exc}")
		return

	if not isinstance(alerts_data, list):
		print("Error: mock alerts data must be a JSON list.")
		return
	if not isinstance(logs_data, list) or not all(isinstance(item, str) for item in logs_data):
		print("Error: mock logs data must be a JSON list of strings.")
		return

	try:
		orchestrator = Orchestrator(logs_data)
	except Exception as exc:
		print(f"Error initializing Orchestrator: {exc}")
		return

	for alert in alerts_data:
		if not isinstance(alert, dict):
			print("\n" + "=" * 80)
			print("Skipped invalid alert entry: expected JSON object.")
			print("=" * 80)
			continue

		alert_id = alert.get("id", "unknown")
		event_type = alert.get("event_type", "unknown")

		print("\n" + "=" * 80)
		print(f"ALERT ID: {alert_id} | EVENT TYPE: {event_type}")
		print("=" * 80)

		try:
			report = orchestrator.triage(alert)
			print(report)
		except Exception as exc:
			print(f"Triage failed for alert {alert_id}: {exc}")
			print("Skipping to next alert...")


if __name__ == "__main__":
	run_triage_pipeline()
