import os
from typing import Any, Dict

from dotenv import load_dotenv

from tools.abuseipdb import AbuseIPDBClient
from tools.virustotal import VirusTotalClient


class ThreatIntelAgent:
	def __init__(self) -> None:
		load_dotenv()

		self.virustotal_api_key = os.getenv("VIRUSTOTAL_API_KEY")
		self.abuseipdb_api_key = os.getenv("ABUSEIPDB_API_KEY")
		self.use_mock = self._should_use_mock()

		if self.use_mock:
			self.virustotal_client = None
			self.abuseipdb_client = None
			return

		if not self.virustotal_api_key:
			raise ValueError(
				"VIRUSTOTAL_API_KEY is not set. Add it to your .env file."
			)
		if not self.abuseipdb_api_key:
			raise ValueError(
				"ABUSEIPDB_API_KEY is not set. Add it to your .env file."
			)

		self.virustotal_client = VirusTotalClient(self.virustotal_api_key)
		self.abuseipdb_client = AbuseIPDBClient(self.abuseipdb_api_key)

	def _should_use_mock(self) -> bool:
		mock_flag = os.getenv("USE_MOCK_APIS", "false").strip().lower() in {"1", "true", "yes"}
		is_dummy_vt = bool(self.virustotal_api_key) and self.virustotal_api_key.strip().lower().startswith("dummy")
		is_dummy_abuse = bool(self.abuseipdb_api_key) and self.abuseipdb_api_key.strip().lower().startswith("dummy")
		return mock_flag or is_dummy_vt or is_dummy_abuse

	def check_ip(self, ip: str) -> Dict[str, Dict[str, Any]]:
		if not ip or not ip.strip():
			raise ValueError("IP address cannot be empty.")

		clean_ip = ip.strip()

		vt_result = self._check_virustotal(clean_ip)
		abuse_result = self._check_abuseipdb(clean_ip)

		return {
			"virustotal": {"malicious_count": vt_result},
			"abuseipdb": {"abuse_confidence_score": abuse_result},
		}

	def summarize(self, ip: str) -> str:
		try:
			result = self.check_ip(ip)
			malicious_count = result["virustotal"]["malicious_count"]
			abuse_score = result["abuseipdb"]["abuse_confidence_score"]

			if malicious_count >= 5 or abuse_score >= 75:
				level = "HIGH"
				message = "strongly indicates malicious activity"
			elif malicious_count > 0 or abuse_score >= 25:
				level = "MEDIUM"
				message = "shows suspicious signals and should be monitored"
			else:
				level = "LOW"
				message = "appears low risk based on current threat intelligence"

			return (
				f"Threat summary for {ip}: {level} risk. "
				f"VirusTotal malicious detections: {malicious_count}. "
				f"AbuseIPDB confidence score: {abuse_score}. "
				f"This IP {message}."
			)
		except Exception as exc:
			raise RuntimeError(f"Failed to summarize threat intelligence for {ip}: {exc}") from exc

	def _check_virustotal(self, ip: str) -> int:
		if self.use_mock:
			last_octet = int(ip.split(".")[-1]) if ip and ip.count(".") == 3 else 0
			return 6 if last_octet % 2 == 0 else 1

		if self.virustotal_client is None:
			raise RuntimeError("VirusTotal client is not initialized.")

		return self.virustotal_client.get_malicious_count(ip)

	def _check_abuseipdb(self, ip: str) -> int:
		if self.use_mock:
			last_octet = int(ip.split(".")[-1]) if ip and ip.count(".") == 3 else 0
			return 80 if last_octet % 2 == 0 else 20

		if self.abuseipdb_client is None:
			raise RuntimeError("AbuseIPDB client is not initialized.")

		return self.abuseipdb_client.get_abuse_confidence_score(ip)


if __name__ == "__main__":
	try:
		agent = ThreatIntelAgent()
		print(agent.summarize("8.8.8.8"))
	except Exception as error:
		print(f"Error: {error}")
