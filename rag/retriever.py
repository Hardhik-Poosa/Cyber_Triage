from pathlib import Path

from langchain_chroma import Chroma
from langchain_huggingface import HuggingFaceEmbeddings


class Retriever:
    def __init__(self) -> None:
        """Initialize the Retriever by loading the ChromaDB vector database."""
        chroma_db_path = Path(__file__).resolve().parent.parent / "data" / "chroma_db"
        
        if not chroma_db_path.exists():
            raise FileNotFoundError(
                f"ChromaDB database not found at {chroma_db_path}. "
                "Please run 'python rag/ingest.py' first to create the database."
            )
        
        try:
            embeddings = HuggingFaceEmbeddings(model_name="all-MiniLM-L6-v2")
            self.vector_db = Chroma(
                persist_directory=str(chroma_db_path),
                embedding_function=embeddings
            )
        except Exception as exc:
            raise RuntimeError(
                f"Failed to load ChromaDB from {chroma_db_path}: {exc}"
            ) from exc

    def query(self, prompt: str, k: int = 3) -> str:
        """
        Search the vector database for the k most relevant chunks.
        
        Args:
            prompt: The search query/prompt
            k: Number of most relevant chunks to retrieve (default: 3)
            
        Returns:
            A single string containing the retrieved chunks joined together.
        """
        if not prompt or not prompt.strip():
            raise ValueError("Prompt cannot be empty.")
        
        if k < 1:
            raise ValueError("k must be at least 1.")
        
        try:
            results = self.vector_db.similarity_search(prompt, k=k)
            
            if not results:
                return "No relevant information found in the database."
            
            # Join all retrieved chunks with separator
            retrieved_text = "\n\n---\n\n".join([doc.page_content for doc in results])
            return retrieved_text
            
        except Exception as exc:
            raise RuntimeError(
                f"Error querying the vector database: {exc}"
            ) from exc


if __name__ == "__main__":
    try:
        retriever = Retriever()
        result = retriever.query("brute force attack response steps")
        print(result)
    except Exception as error:
        print(f"Error: {error}")
