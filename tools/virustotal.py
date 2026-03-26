from typing import Any, Dict

import requests


class VirusTotalClient:
	def __init__(self, api_key: str) -> None:
		if not api_key or not api_key.strip():
			raise ValueError("VirusTotal API key cannot be empty.")
		self.api_key = api_key.strip()

	def get_malicious_count(self, ip: str) -> int:
		if not ip or not ip.strip():
			raise ValueError("IP address cannot be empty.")

		url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip.strip()}"
		headers = {"x-apikey": self.api_key}

		try:
			response = requests.get(url, headers=headers, timeout=20)
			response.raise_for_status()
			data: Dict[str, Any] = response.json()
			return int(
				data.get("data", {})
				.get("attributes", {})
				.get("last_analysis_stats", {})
				.get("malicious", 0)
			)
		except requests.HTTPError as exc:
			status_code = exc.response.status_code if exc.response is not None else "unknown"
			raise RuntimeError(
				f"VirusTotal API request failed for IP {ip} with status {status_code}."
			) from exc
		except requests.RequestException as exc:
			raise RuntimeError(f"VirusTotal connection error for IP {ip}: {exc}") from exc
		except (TypeError, ValueError, KeyError) as exc:
			raise RuntimeError(f"VirusTotal response parsing failed for IP {ip}.") from exc
