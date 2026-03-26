from pathlib import Path

from langchain_community.document_loaders import TextLoader
from langchain_text_splitters import RecursiveCharacterTextSplitter
from langchain_community.embeddings import HuggingFaceEmbeddings
from langchain_chroma import Chroma


def ingest_playbooks() -> int:
    """
    Load playbooks from data/playbooks/, split into chunks, embed, and store in ChromaDB.
    
    Returns:
        int: Number of chunks ingested into the vector database.
    """
    project_root = Path(__file__).resolve().parent.parent
    playbooks_dir = project_root / "data" / "playbooks"
    
    if not playbooks_dir.exists():
        print(f"Error: {playbooks_dir} directory not found.")
        return 0
    
    txt_files = list(playbooks_dir.glob("*.txt"))
    
    if not txt_files:
        print(f"No .txt files found in {playbooks_dir}")
        return 0
    
    print(f"Found {len(txt_files)} playbook file(s). Loading...")
    
    # Load all documents
    documents = []
    for txt_file in txt_files:
        try:
            loader = TextLoader(str(txt_file), encoding="utf-8")
            docs = loader.load()
            documents.extend(docs)
            print(f"  Loaded: {txt_file.name}")
        except Exception as e:
            print(f"  Error loading {txt_file.name}: {e}")
    
    if not documents:
        print("No documents loaded.")
        return 0
    
    print(f"\nTotal documents loaded: {len(documents)}")
    
    # Split documents into chunks
    text_splitter = RecursiveCharacterTextSplitter(
        chunk_size=500,
        chunk_overlap=50
    )
    chunks = text_splitter.split_documents(documents)
    print(f"Split into {len(chunks)} chunks.")
    
    # Create embeddings
    print("\nCreating embeddings using 'all-MiniLM-L6-v2'...")
    embeddings = HuggingFaceEmbeddings(model_name="all-MiniLM-L6-v2")
    
    # Persist to ChromaDB
    chroma_db_path = project_root / "data" / "chroma_db"
    print(f"Storing chunks in ChromaDB at {chroma_db_path}...")
    
    vector_store = Chroma.from_documents(
        documents=chunks,
        embedding=embeddings,
        persist_directory=str(chroma_db_path)
    )
    
    vector_store.persist()
    
    print(f"\n✓ Ingestion complete! {len(chunks)} chunks stored in ChromaDB.")
    return len(chunks)


if __name__ == "__main__":
    ingest_playbooks()
