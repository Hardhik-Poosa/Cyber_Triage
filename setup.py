from rag.ingest import ingest_playbooks


def main() -> None:
    print("Initializing vector database from playbooks...")
    chunks = ingest_playbooks()
    if chunks <= 0:
        raise RuntimeError("Setup failed: no playbook chunks were ingested.")
    print(f"Setup complete. Ingested {chunks} chunks.")


if __name__ == "__main__":
    main()
