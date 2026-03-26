from pathlib import Path

from langchain_chroma import Chroma
from langchain_huggingface import HuggingFaceEmbeddings


class LongTermMemory:
	def __init__(self) -> None:
		self.persist_directory = str(
			Path(__file__).resolve().parent.parent / "data" / "long_term_memory"
		)

		try:
			Path(self.persist_directory).mkdir(parents=True, exist_ok=True)
			self.embeddings = HuggingFaceEmbeddings(model_name="all-MiniLM-L6-v2")
			self.vector_store = Chroma(
				collection_name="incident_summaries",
				embedding_function=self.embeddings,
				persist_directory=self.persist_directory,
			)
		except Exception as exc:
			raise RuntimeError(
				f"Failed to initialize long-term memory store at {self.persist_directory}: {exc}"
			) from exc

	def store_incident(self, incident_id: str, summary: str) -> None:
		if not incident_id or not incident_id.strip():
			raise ValueError("incident_id cannot be empty.")
		if not summary or not summary.strip():
			raise ValueError("summary cannot be empty.")

		clean_incident_id = incident_id.strip()
		clean_summary = summary.strip()

		try:
			self.vector_store.add_texts(
				texts=[clean_summary],
				metadatas=[{"incident_id": clean_incident_id}],
				ids=[clean_incident_id],
			)
		except Exception as exc:
			raise RuntimeError(
				f"Failed to store incident '{clean_incident_id}' in long-term memory: {exc}"
			) from exc

	def retrieve_similar(self, query: str, k: int = 3) -> str:
		if not query or not query.strip():
			raise ValueError("query cannot be empty.")
		if k < 1:
			raise ValueError("k must be at least 1.")

		try:
			documents = self.vector_store.similarity_search(query=query.strip(), k=k)
		except Exception as exc:
			raise RuntimeError(f"Failed to retrieve similar incidents: {exc}") from exc

		if not documents:
			return "No similar incidents found."

		lines = ["Similar Past Incidents:"]
		for index, document in enumerate(documents, start=1):
			incident_id = document.metadata.get("incident_id", "unknown")
			lines.append(f"{index}. Incident ID: {incident_id}")
			lines.append(f"   Summary: {document.page_content}")

		return "\n".join(lines)

	def clear(self) -> None:
		try:
			self.vector_store.delete_collection()
			self.vector_store = Chroma(
				collection_name="incident_summaries",
				embedding_function=self.embeddings,
				persist_directory=self.persist_directory,
			)
		except Exception as exc:
			raise RuntimeError(f"Failed to clear long-term memory store: {exc}") from exc


if __name__ == "__main__":
	try:
		memory = LongTermMemory()
		memory.clear()

		memory.store_incident(
			"INC-001",
			"Brute force SSH attack from multiple external IPs caused repeated login failures. "
			"Response included blocking attacker IPs, enforcing MFA, and rotating credentials.",
		)
		memory.store_incident(
			"INC-002",
			"Endpoint malware infection was detected by EDR after a phishing email. "
			"Response included host isolation, malware removal, and IOC sweep across fleet.",
		)

		result = memory.retrieve_similar("brute force SSH attack", k=3)
		print(result)
	except Exception as error:
		print(f"Error: {error}")
