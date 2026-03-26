from typing import Any, Dict, List, Optional

from elasticsearch import Elasticsearch


class ElasticClient:
	def __init__(self, hosts: Optional[List[str]] = None) -> None:
		self.hosts = hosts or ["http://localhost:9200"]
		self.client = Elasticsearch(self.hosts)

	def is_available(self) -> bool:
		try:
			return bool(self.client.ping())
		except Exception:
			return False

	def search(self, index: str, query: Dict[str, Any], size: int = 10) -> List[Dict[str, Any]]:
		if not index or not index.strip():
			raise ValueError("index cannot be empty.")

		response = self.client.search(index=index.strip(), query=query, size=size)
		hits = response.get("hits", {}).get("hits", [])
		return [hit.get("_source", {}) for hit in hits]
