# TriageIQ AI Investigator (`agent-service`)

Stateless Python 3.12 microservice providing optional LLM-assisted explanation and remediation rationale for TriageIQ incidents using **FastAPI**, **LangGraph**, and **Google Gemini** (`langchain-google-genai`).

> All detection rules (`R1`–`R7`, `G1`–`G6`), correlation, severity/confidence scores, and simulated containment execution remain **100% deterministic** inside the Next.js/Supabase backend. If this service or `GEMINI_API_KEY` is missing, rate-limited, or times out, TriageIQ automatically falls back to deterministic templates (`{ "source": "template" }`).

## Local Setup (`uv`)

```bash
cd agent-service
uv venv --python 3.12
uv pip install --python .venv/Scripts/python.exe -e ".[dev]"   # Windows
# uv pip install --python .venv/bin/python -e ".[dev]"      # macOS/Linux
```

Set environment variables (see root `.env.example` — never commit real keys):

```bash
export GEMINI_API_KEY="your-gemini-api-key"
# Required: choose an active Gemini chat model ID from https://ai.google.dev/gemini-api/docs/models
export GEMINI_MODEL="<verified-gemini-chat-model>"
export AGENT_SERVICE_TOKEN="replace-with-shared-secret"
export AGENT_TIMEOUT_SECONDS=20
export AGENT_MAX_REQUESTS_PER_MINUTE=12
export LLM_ALLOW_LIVE_DATA=false
```

Start the FastAPI server:

```bash
.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8001 --reload
```

## Optional local MiniLM semantic retrieval

The local CPU embedder reads `vocab.txt` and `model.safetensors` from the Hugging Face cache snapshot of `sentence-transformers/all-MiniLM-L6-v2` at revision `1110a243fdf4706b3f48f1d95db1a4f5529b4d41`. Place the pinned checkpoint in the standard snapshot location under your home directory; the implementation in `app/rag/local_minilm.py` verifies the weights SHA-256. The model weights and generated index are excluded from Git.

After obtaining the pinned files, configure the following in the local agent-service `.env` (retain existing secrets):

```dotenv
EMBEDDING_MODEL=local:all-MiniLM-L6-v2
EMBEDDING_DIM=384
RAG_INDEX_DIR=.cache/minilm-index
RAG_EMBEDDING_CACHE_DIR=.cache/minilm-index/cache
RERANKER=deterministic
LLM_ALLOW_LIVE_DATA=false
```

Build and benchmark the matching index on Windows:

```powershell
.\.venv\Scripts\python.exe -m app.rag.build_local
```

Restart the agent service after building. The report is written to `.cache/minilm-index/retrieval.json`. The verified benchmark is published in [docs/retrieval-minilm.json](../docs/retrieval-minilm.json). Docker currently builds the separate fake index, so cloud semantic retrieval requires separate provisioning.

## Tests & Lint

```bash
.venv/bin/ruff check app tests evals
.venv/bin/pytest -v
# Optional real-Gemini smoke test (skipped unless -m live and GEMINI_API_KEY set):
.venv/bin/pytest -m live -v
```

# Evaluation Harness, Phase 2 RAG Index & Regression Gate

```bash
# Build or refresh the KB index (BM25 + vector, fails on poisoned KB entries)
.venv/bin/python -m app.rag.build_index --fake-embeddings

# Offline CI mode (uses FakeChatModel + FakeHashEmbedder + deterministic fake judge)
.venv/bin/python -m evals.run --suite all --mode fake --model fake-test-model --out evals/results/ci-fake.json --compare evals/baseline.json --thresholds evals/thresholds.yaml

# Held-out prompt injection suite & retrieval-only ablation suite
.venv/bin/python -m evals.run --suite injection_heldout --mode fake --model fake-test-model --compare evals/baseline.json
.venv/bin/python -m evals.run --suite retrieval --mode fake --model fake-test-model

# Live Gemini mode (requires GEMINI_API_KEY & active GEMINI_MODEL; optional JUDGE_MODEL)
.venv/bin/python -m evals.run --suite all --mode live --model <verified-gemini-chat-model> --limit 10 --out evals/results/live.json --compare evals/baseline.json
```
