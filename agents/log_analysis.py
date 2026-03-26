import re
from typing import Dict, List, Set


class LogAnalysisAgent:
	def __init__(self, log_entries: List[str]) -> None:
		if not isinstance(log_entries, list):
			raise ValueError("log_entries must be a list of strings.")
		if not all(isinstance(entry, str) for entry in log_entries):
			raise ValueError("Each log entry must be a string.")

		self.log_entries = log_entries

	def analyze(self, alert: Dict[str, str]) -> str:
		try:
			self._validate_alert(alert)
			source_ip = alert["source_ip"]
			event_type = alert["event_type"]
			timestamp = alert["timestamp"]

			relevant_logs = [line for line in self.log_entries if source_ip in line]

			failed_login_count = 0
			successful_login_count = 0
			unique_ports: Set[str] = set()

			for line in relevant_logs:
				lowered = line.lower()
				if "failed login" in lowered or "login failed" in lowered:
					failed_login_count += 1
				if "successful login" in lowered or "login success" in lowered:
					successful_login_count += 1

				port_match = re.search(r"\bport\s*[:=]?\s*(\d{1,5})\b", lowered)
				if port_match:
					unique_ports.add(port_match.group(1))

			ports_summary = ", ".join(sorted(unique_ports)) if unique_ports else "none"
			return (
				f"Log analysis for alert ({event_type}) at {timestamp} from {source_ip}: "
				f"found {len(relevant_logs)} matching log entries, "
				f"{failed_login_count} failed login attempts, "
				f"{successful_login_count} successful logins, "
				f"and {len(unique_ports)} unique ports accessed ({ports_summary})."
			)
		except Exception as exc:
			raise RuntimeError(f"Failed to analyze alert logs: {exc}") from exc

	def detect_lateral_movement(self, source_ip: str) -> str:
		if not source_ip or not isinstance(source_ip, str):
			raise ValueError("source_ip must be a non-empty string.")

		try:
			destination_ips: Set[str] = set()
			for line in self.log_entries:
				if source_ip not in line:
					continue

				destination_match = re.search(
					r"\bdst(?:_ip)?\s*[:=]\s*((?:\d{1,3}\.){3}\d{1,3})\b",
					line,
					flags=re.IGNORECASE,
				)
				if destination_match:
					destination_ips.add(destination_match.group(1))

			if len(destination_ips) > 1:
				sorted_targets = ", ".join(sorted(destination_ips))
				return (
					f"Warning: potential lateral movement detected for source IP {source_ip}. "
					f"Observed connections to multiple destination IPs: {sorted_targets}."
				)

			return f"No lateral movement detected for source IP {source_ip}."
		except Exception as exc:
			raise RuntimeError(f"Failed to detect lateral movement: {exc}") from exc

	def _validate_alert(self, alert: Dict[str, str]) -> None:
		if not isinstance(alert, dict):
			raise ValueError("alert must be a dictionary.")

		required_keys = {"source_ip", "event_type", "timestamp"}
		missing_keys = required_keys - set(alert.keys())
		if missing_keys:
			raise ValueError(f"alert is missing required keys: {', '.join(sorted(missing_keys))}")

		for key in required_keys:
			value = alert.get(key)
			if not isinstance(value, str) or not value.strip():
				raise ValueError(f"alert['{key}'] must be a non-empty string.")
if __name__ == "__main__":
	try:
		logs = [
			"2026-03-25T10:10:00Z src=203.0.113.50 dst_ip=10.0.0.4 port=22 failed login user=admin",
			"2026-03-25T10:11:05Z src=203.0.113.50 dst_ip=10.0.0.8 port=445 failed login user=svc_backup",
			"2026-03-25T10:13:10Z src=203.0.113.50 dst_ip=10.0.0.8 port=3389 successful login user=it_admin",
		]
		agent = LogAnalysisAgent(logs)
		alert = {
			"source_ip": "203.0.113.50",
			"event_type": "brute_force_attempt",
			"timestamp": "2026-03-25T10:15:00Z",
		}
		print(agent.analyze(alert))
		print(agent.detect_lateral_movement("203.0.113.50"))
	except Exception as error:
		print(f"Error: {error}")
