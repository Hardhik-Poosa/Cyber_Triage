# Cyber-Defense Triage First Responder

An agentic AI SOC assistant that triages security alerts, correlates logs, retrieves playbooks with RAG, and generates structured incident reports.

The project supports two execution modes:
- Mock mode (default): safe local demo with dummy `.env` values and no real API calls.
- Live mode: real Groq, VirusTotal, AbuseIPDB, and Ollama integrations.

## What This Project Does

For each alert, the system:
1. Checks source IP reputation using threat intelligence.
2. Analyzes related logs and detects potential lateral movement.
3. Retrieves relevant response playbooks from a ChromaDB vector store.
4. Uses a local model for risk-oriented log interpretation.
5. Uses a cloud model to synthesize a final triage report.
6. Stores final report summaries in long-term vector memory.

## System Architecture

```text
											 +-----------------------------+
											 |      Input Alert + Logs     |
											 +--------------+--------------+
																			|
																			v
												 +------------+------------+
												 |        Orchestrator     |
												 |   (6-step triage flow)  |
												 +------------+------------+
																			|
				+-----------------------------+-----------------------------+
				|                             |                             |
				v                             v                             v
+---------------+           +----------------+            +----------------+
| Threat Intel  |           | Log Analysis   |            | KB Agent (RAG) |
| Agent         |           | Agent          |            |                |
| - VirusTotal  |           | - Event counts |            | - ChromaDB     |
| - AbuseIPDB   |           | - Port summary |            | - MITRE tactic |
| - Mock mode   |           | - Lateral move |            | - Playbook ctx |
+-------+-------+           +--------+-------+            +--------+-------+
				|                            |                             |
				+----------------------------+-----------------------------+
																		 |
																		 v
												 +-----------+-----------+
												 |   Short-Term Memory   |
												 | (session findings)    |
												 +-----------+-----------+
																		 |
										+----------------+----------------+
										|                                 |
										v                                 v
				 +----------------------+           +----------------------+
				 | Local Model          |           | Cloud Model          |
				 | (Ollama Mistral)     |           | (Groq Llama 3.3)     |
				 | or mock local output |           | or mock final report |
				 +----------+-----------+           +----------+-----------+
										|                                  |
										+----------------+-----------------+
																		 |
																		 v
												 +-----------+-----------+
												 |   Final Triage Report |
												 | Severity / MITRE /    |
												 | Summary / Actions     |
												 +-----------+-----------+
																		 |
																		 v
												 +-----------+-----------+
												 |    Long-Term Memory   |
												 | (incident summaries)  |
												 +-----------------------+
```

## Implemented Agents (Detailed)

This project uses a multi-agent pattern where each agent has a single focused responsibility and the Orchestrator combines their outputs into one decision.

### 1) Orchestrator Agent

Role:
- Central coordinator for the full triage workflow.

What it does:
1. Validates incoming alert fields (`id`, `source_ip`, `event_type`, `description`, `timestamp`)
2. Runs threat intelligence checks
3. Runs log analysis
4. Retrieves playbook and MITRE context from RAG
5. Requests local model analysis on related raw logs
6. Requests cloud model synthesis for the final report
7. Persists final report into long-term memory

Why this matters:
- Keeps business flow deterministic and auditable.
- Prevents tightly coupling every module with every other module.

### 2) ThreatIntelAgent

Role:
- Estimates source IP risk using external reputation signals.

Implemented behavior:
- Queries VirusTotal and AbuseIPDB (live mode)
- Uses deterministic mock scoring in mock mode (`USE_MOCK_APIS=true`)
- Returns normalized structure:
	- `virustotal.malicious_count`
	- `abuseipdb.abuse_confidence_score`

Why this matters:
- Adds external context to avoid decisions based only on local logs.

### 3) LogAnalysisAgent

Role:
- Extracts behavioral evidence from raw logs.

Implemented behavior:
- Filters logs by `source_ip`
- Counts failed and successful logins
- Extracts unique destination ports
- Detects potential lateral movement by identifying multiple destination hosts from the same source IP

Why this matters:
- Converts unstructured log lines into measurable evidence used in final risk scoring.

### 4) KBAgent (Knowledge Base Agent)

Role:
- Retrieves incident-response knowledge using semantic search over playbooks.

Implemented behavior:
- Queries Chroma vector DB via `Retriever`
- Returns relevant playbook chunks
- Extracts MITRE ATT&CK tactic from retrieved content when present

Why this matters:
- Grounds recommendations in known playbook procedures instead of only LLM-generated text.

### 5) LocalModel Component (acts as local analysis agent)

Role:
- Performs local risk-focused interpretation of related logs.

Implemented behavior:
- Live mode: calls local Ollama model (`mistral`)
- Mock mode: returns deterministic local analysis text

Why this matters:
- Supports privacy-preserving analysis paths where sensitive logs should remain local.

### 6) CloudModel Component (acts as synthesis agent)

Role:
- Produces the final human-readable SOC triage report.

Implemented behavior:
- Live mode: Groq completion using Llama model
- Mock mode: deterministic report template with Severity, MITRE Tactic, Summary, Recommended Actions

Why this matters:
- Turns many intermediate findings into one standardized report format for analysts.

## RAG Explained Clearly

RAG stands for Retrieval-Augmented Generation.

In simple words:
- Retrieval: find the most relevant knowledge snippets from your incident playbooks.
- Augmented: attach those snippets to the model prompt.
- Generation: generate an answer/report using both model knowledge and retrieved evidence.

### RAG Pipeline In This Project

1. Ingestion (`rag/ingest.py`)
- Load text playbooks from `data/playbooks`
- Split long text into chunks (chunking)
- Convert chunks into vectors (embeddings)
- Store vectors in ChromaDB

2. Retrieval (`rag/retriever.py`)
- Convert incoming query (alert description) into an embedding
- Run similarity search in ChromaDB
- Return top-k most relevant chunks

3. Agent usage (`agents/kb_agent.py`)
- KBAgent asks retriever for relevant chunks
- Extracts MITRE tactic if available
- Sends retrieval output to Orchestrator as evidence

4. Report synthesis (`agents/orchestrator.py` + model layers)
- Retrieved knowledge is combined with threat intel + logs
- Final report is generated with stronger grounding

### Why RAG Is Useful Here

- Reduces hallucination risk by giving explicit playbook context
- Keeps recommendations aligned with your own response procedures
- Makes updates easy: add/edit playbook files and re-run ingestion

## Terminology Glossary

- Agent:
	- A focused software unit that performs a specific task (for example, log analysis or threat intel lookup).

- Orchestration:
	- The control logic that decides which agent runs, in what order, and how outputs are combined.

- Triage:
	- The process of quickly assessing an alert's urgency, impact, and recommended next actions.

- Threat Intelligence:
	- External security context (IP/domain/file reputation, abuse history, malware signals) used to enrich investigations.

- IOC (Indicator of Compromise):
	- A suspicious artifact such as a malicious IP, domain, hash, or process pattern.

- MITRE ATT&CK:
	- A knowledge base of adversary tactics and techniques used to describe attack behavior in a standardized way.

- Tactic (MITRE):
	- High-level attacker objective (for example, Credential Access, Lateral Movement).

- Technique (MITRE):
	- Specific method used by an attacker to achieve a tactic.

- RAG (Retrieval-Augmented Generation):
	- Method that combines retrieved knowledge with model generation for more grounded output.

- Embedding:
	- Numeric vector representation of text used for semantic similarity search.

- Vector Database:
	- Database optimized to store vectors and find nearest neighbors (semantic matches).

- Chunking:
	- Splitting long documents into smaller sections before embedding and retrieval.

- Similarity Search:
	- Retrieving text chunks whose embeddings are closest to the query embedding.

- Short-Term Memory:
	- In-run working memory that stores intermediate findings for one alert/session.

- Long-Term Memory:
	- Persistent storage of final incident summaries for future comparison and retrieval.

- Mock Mode:
	- Safe development mode where deterministic placeholders replace external API/model calls.

- Live Mode:
	- Production-like mode where real API keys and model endpoints are used.

## Repository Structure

```text
.
├── agents/
│   ├── orchestrator.py         # Main triage pipeline coordinator
│   ├── threat_intel.py         # Threat intel agent (live + mock mode)
│   ├── log_analysis.py         # Log parsing and lateral movement detection
│   └── kb_agent.py             # RAG playbook + MITRE tactic extraction
├── data/
│   ├── mock_alerts.json        # Sample alerts for batch run
│   ├── mock_logs.json          # Sample logs for batch run
│   ├── playbooks/              # Incident response playbook source text
│   ├── chroma_db/              # RAG vector database
│   └── long_term_memory/       # Long-term incident vector memory
├── frontend/
│   └── app.py                  # Streamlit UI
├── memory/
│   ├── short_term.py           # In-memory session findings
│   └── long_term.py            # Persistent incident storage in Chroma
├── models/
│   ├── local_model.py          # Ollama integration + mock fallback
│   └── cloud_model.py          # Groq integration + mock fallback
├── rag/
│   ├── ingest.py               # Playbook ingestion to ChromaDB
│   └── retriever.py            # Chroma similarity retrieval
├── tools/
│   ├── virustotal.py           # VirusTotal API wrapper
│   ├── abuseipdb.py            # AbuseIPDB API wrapper
│   └── elastic_client.py       # Optional Elasticsearch helper
├── main.py                     # CLI batch triage runner
├── setup.py                    # One-time setup for playbook ingestion
├── .env.example                # Safe dummy environment template
└── requirements.txt
```

## Prerequisites

- Python 3.10+
- `pip`
- Optional for live local model mode: Ollama running on `http://localhost:11434`

## Quick Start (Recommended: Mock Mode)

Mock mode is enabled by default in `.env` and `.env.example`.
This means no real external API calls are made.

1. Install dependencies:

```bash
pip install -r requirements.txt
```

2. Initialize RAG vector database:

```bash
python setup.py
```

3. Run batch triage (CLI):

```bash
python main.py
```

4. Or run the Streamlit UI:

```bash
streamlit run frontend/app.py
```

## Environment Configuration

### Default `.env` (safe dummy values)

```env
USE_MOCK_APIS=true
OLLAMA_BASE_URL=http://localhost:11434
GROQ_API_KEY=dummy_groq_api_key
VIRUSTOTAL_API_KEY=dummy_virustotal_api_key
ABUSEIPDB_API_KEY=dummy_abuseipdb_api_key
```

With `USE_MOCK_APIS=true`, the app:
- Does not call real Groq/VirusTotal/AbuseIPDB APIs.
- Does not require Ollama to be running.
- Produces deterministic mock analysis output for testing.

### Switch To Live APIs

To use real services:
1. Set `USE_MOCK_APIS=false`
2. Replace dummy keys with real keys in `.env`
3. Ensure Ollama is running and `mistral` is pulled

Example:

```bash
ollama serve
ollama pull mistral
```

## Triage Output Format

The final report is synthesized with these sections:
- Severity
- MITRE Tactic
- Summary
- Recommended Actions

## Supported Alert Types

- `brute_force_attempt`
- `port_scan`
- `malware_detected`
- `suspicious_outbound`
- `privilege_escalation`

## Operational Notes

- `rag/retriever.py` and `memory/long_term.py` use project-root-based paths, so running from different directories is supported.
- If vector DB is missing, run `python setup.py`.
- Long-term memory data persists in `data/long_term_memory`.

## Troubleshooting

- Error: ChromaDB database not found
	- Run: `python setup.py`

- Error: Missing API key
	- Use `.env.example` as template
	- For local testing, keep `USE_MOCK_APIS=true`

- Error: Ollama connection failed
	- In mock mode this is bypassed
	- In live mode: start Ollama and verify `OLLAMA_BASE_URL`

## Security Note

- `.env` is git-ignored and should never contain production secrets in shared commits.
- Keep mock values for demos and coursework unless explicitly testing live services.
