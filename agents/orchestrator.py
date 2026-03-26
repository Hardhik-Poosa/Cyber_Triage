import sys
from pathlib import Path
from typing import Dict, List

try:
	from agents.kb_agent import KBAgent
	from agents.log_analysis import LogAnalysisAgent
	from agents.threat_intel import ThreatIntelAgent
	from memory.long_term import LongTermMemory
	from memory.short_term import ShortTermMemory
	from models.cloud_model import CloudModel
	from models.local_model import LocalModel
except ModuleNotFoundError:
	sys.path.append(str(Path(__file__).resolve().parents[1]))
	from agents.kb_agent import KBAgent
	from agents.log_analysis import LogAnalysisAgent
	from agents.threat_intel import ThreatIntelAgent
	from memory.long_term import LongTermMemory
	from memory.short_term import ShortTermMemory
	from models.cloud_model import CloudModel
	from models.local_model import LocalModel


class Orchestrator:
	def __init__(self, log_entries: List[str]) -> None:
		if not isinstance(log_entries, list) or not all(isinstance(item, str) for item in log_entries):
			raise ValueError("log_entries must be a list of strings.")

		try:
			self.log_entries = log_entries
			self.cloud_model = CloudModel()
			self.local_model = LocalModel()
			self.threat_intel_agent = ThreatIntelAgent()
			self.log_analysis_agent = LogAnalysisAgent(log_entries)
			self.kb_agent = KBAgent()
			self.short_term_memory = ShortTermMemory()
			self.long_term_memory = LongTermMemory()
		except Exception as exc:
			raise RuntimeError(f"Failed to initialize orchestrator components: {exc}") from exc

	def triage(self, alert: Dict[str, str]) -> str:
		try:
			self._validate_alert(alert)
			self.short_term_memory.clear()

			alert_id = alert["id"].strip()
			source_ip = alert["source_ip"].strip()
			description = alert["description"].strip()

			# Step 1: Threat intelligence check
			try:
				threat_result = self.threat_intel_agent.check_ip(source_ip)
				threat_summary = self.threat_intel_agent.summarize(source_ip)
				self.short_term_memory.add_finding(
					"ThreatIntelAgent",
					f"IP check result: {threat_result}",
				)
				self.short_term_memory.add_finding("ThreatIntelAgent", threat_summary)
			except Exception as exc:
				raise RuntimeError(f"Step 1 failed (ThreatIntelAgent): {exc}") from exc

			# Step 2: Log analysis and lateral movement detection
			try:
				log_analysis_summary = self.log_analysis_agent.analyze(alert)
				lateral_movement_summary = self.log_analysis_agent.detect_lateral_movement(source_ip)
				self.short_term_memory.add_finding("LogAnalysisAgent", log_analysis_summary)
				self.short_term_memory.add_finding("LogAnalysisAgent", lateral_movement_summary)
			except Exception as exc:
				raise RuntimeError(f"Step 2 failed (LogAnalysisAgent): {exc}") from exc

			# Step 3: Playbook and MITRE tactic retrieval
			try:
				playbook_content = self.kb_agent.query_playbook(description)
				mitre_tactic = self.kb_agent.get_mitre_tactic(description)
				self.short_term_memory.add_finding("KBAgent", f"Relevant playbook:\n{playbook_content}")
				self.short_term_memory.add_finding("KBAgent", f"MITRE ATT&CK Tactic: {mitre_tactic}")
			except Exception as exc:
				raise RuntimeError(f"Step 3 failed (KBAgent): {exc}") from exc

			# Step 4: Local model analysis on raw related logs
			try:
				related_logs = [line for line in self.log_entries if source_ip in line]
				related_logs_text = "\n".join(related_logs) if related_logs else "No related logs found."
				local_prompt = (
					"Analyze the following security logs and provide a brief risk-focused analysis. "
					"Highlight suspicious behavior, likely attack type, and immediate containment steps.\n\n"
					f"Alert Description: {description}\n"
					f"Source IP: {source_ip}\n"
					f"Logs:\n{related_logs_text}"
				)
				local_analysis = self.local_model.query(local_prompt)
				self.short_term_memory.add_finding("LocalModel", local_analysis)
			except Exception as exc:
				raise RuntimeError(f"Step 4 failed (LocalModel): {exc}") from exc

			# Step 5: Cloud model synthesis for final report
			try:
				short_term_summary = self.short_term_memory.get_summary()
				cloud_prompt = (
					"You are a SOC triage assistant. Use the findings below to generate a final triage report. "
					"The report MUST include exactly these sections:\n"
					"Severity (Critical/High/Medium/Low)\n"
					"MITRE Tactic\n"
					"Summary\n"
					"Recommended Actions\n\n"
					f"Alert ID: {alert_id}\n"
					f"Alert Type: {alert['event_type']}\n"
					f"Alert Timestamp: {alert['timestamp']}\n"
					f"Alert Description: {description}\n\n"
					f"Findings:\n{short_term_summary}"
				)
				final_report = self.cloud_model.query(cloud_prompt)
			except Exception as exc:
				raise RuntimeError(f"Step 5 failed (CloudModel): {exc}") from exc

			# Step 6: Store final report in long-term memory
			try:
				self.long_term_memory.store_incident(alert_id, final_report)
			except Exception as exc:
				raise RuntimeError(f"Step 6 failed (LongTermMemory): {exc}") from exc

			return final_report
		except Exception as exc:
			raise RuntimeError(f"Triage failed for alert {alert.get('id', 'unknown')}: {exc}") from exc

	def _validate_alert(self, alert: Dict[str, str]) -> None:
		if not isinstance(alert, dict):
			raise ValueError("alert must be a dictionary.")

		required_keys = {"id", "source_ip", "event_type", "description", "timestamp"}
		missing_keys = required_keys - set(alert.keys())
		if missing_keys:
			raise ValueError(f"alert is missing required keys: {', '.join(sorted(missing_keys))}")

		for key in required_keys:
			value = alert.get(key)
			if not isinstance(value, str) or not value.strip():
				raise ValueError(f"alert['{key}'] must be a non-empty string.")


if __name__ == "__main__":
	try:
		mock_logs = [
			"2026-03-25T10:10:00Z src=203.0.113.50 dst_ip=10.0.0.4 port=22 failed login user=admin",
			"2026-03-25T10:11:05Z src=203.0.113.50 dst_ip=10.0.0.4 port=22 failed login user=root",
			"2026-03-25T10:12:20Z src=203.0.113.50 dst_ip=10.0.0.8 port=445 failed login user=svc_backup",
			"2026-03-25T10:13:10Z src=203.0.113.50 dst_ip=10.0.0.8 port=3389 successful login user=it_admin",
			"2026-03-25T10:14:45Z src=198.51.100.7 dst_ip=10.0.0.12 port=443 successful login user=webapp",
		]

		mock_alert = {
			"id": "ALERT-2026-001",
			"source_ip": "203.0.113.50",
			"event_type": "brute_force_attempt",
			"description": "multiple failed SSH login attempts from external IP",
			"timestamp": "2026-03-25T10:15:00Z",
		}

		orchestrator = Orchestrator(mock_logs)
		report = orchestrator.triage(mock_alert)
		print(report)
	except Exception as error:
		print(f"Error: {error}")
