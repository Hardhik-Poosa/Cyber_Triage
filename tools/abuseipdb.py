from typing import Any, Dict

import requests


class AbuseIPDBClient:
	def __init__(self, api_key: str) -> None:
		if not api_key or not api_key.strip():
			raise ValueError("AbuseIPDB API key cannot be empty.")
		self.api_key = api_key.strip()

	def get_abuse_confidence_score(self, ip: str) -> int:
		if not ip or not ip.strip():
			raise ValueError("IP address cannot be empty.")

		url = "https://api.abuseipdb.com/api/v2/check"
		headers = {"Key": self.api_key, "Accept": "application/json"}
		params = {"ipAddress": ip.strip(), "maxAgeInDays": 90}

		try:
			response = requests.get(url, headers=headers, params=params, timeout=20)
			response.raise_for_status()
			data: Dict[str, Any] = response.json()
			return int(data.get("data", {}).get("abuseConfidenceScore", 0))
		except requests.HTTPError as exc:
			status_code = exc.response.status_code if exc.response is not None else "unknown"
			raise RuntimeError(
				f"AbuseIPDB API request failed for IP {ip} with status {status_code}."
			) from exc
		except requests.RequestException as exc:
			raise RuntimeError(f"AbuseIPDB connection error for IP {ip}: {exc}") from exc
		except (TypeError, ValueError, KeyError) as exc:
			raise RuntimeError(f"AbuseIPDB response parsing failed for IP {ip}.") from exc
