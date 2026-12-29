---
title: ToolGrade
emoji: 🛡️
colorFrom: gray
colorTo: green
sdk: gradio
sdk_version: "6.34.0"
python_version: "3.12"
app_file: app.py
pinned: false
---
# ToolGrade

**ToolGrade** is a passive security scanner for remote Model Context Protocol
(MCP) server manifests (`tools/list`). It evaluates tool descriptions and
schemas for prompt injection, credential/path access, concealment instructions,
argument hijacking, and cross-tool shadowing.

It runs as a three-tier cascade:

1. **Stage 1 — `heuristics_v2`**: fast regex gate for high-signal patterns plus
   hygiene checks.
2. **Stage 1.5 — `semantic_gate_v1`**: local `all-MiniLM-L6-v2` embeddings
   compare tool text (including parameter descriptions) against known attack
   prototypes. Runs locally — no cloud call needed.
3. **Stage 2 — `llm_judge_v1`**: optional, schema-constrained Gemini judge that
   reviews only tools escalated by the first two stages. Skipped when no API
   key is configured.

Both the Gradio web demo (`app.py`) and the FastAPI service (`api.py`) use the
same detector pipeline. PostgreSQL is optional and only needed for the batch
crawl/evaluation pipeline (`crawler/`, `detectors/*.py`, `report.py`).

## Architecture

```text
Remote MCP URL / Pasted tools/list JSON
                 │
                 ▼
     Gradio UI (app.py) / FastAPI (api.py)
     • SSRF validation + manifest fetch
     • size / tool-count limits
                 │
                 ▼
   Stage 1: `detectors/heuristics.py` (`heuristics_v2`)
     • Regex gate + hygiene checks
                 │
                 ▼  (all flagged candidates)
   Stage 1.5: `detectors/semantic_gate.py` (`semantic_gate_v1`)
     • Local MiniLM prototype similarity (threshold 0.45)
                 │
                 ▼  (only flagged candidates, if enabled)
   Stage 2: `detectors/llm_judge.py` (`llm_judge_v1`)
     • Gemini reasoning pass; suppresses false positives
                 │
                 ▼
     JSON / HTML results ──► `report.py` (batch DB mode)
```

## Project Structure

```text
toolGrade/
├── app.py                        # Gradio web demo
├── api.py                        # FastAPI service (/scan, /health)
├── crawler/
│   ├── crawl.py                  # Remote MCP manifest crawler → Postgres
│   └── crawler.txt               # Seed server list (slug,url)
├── db/
│   └── schema.sql                # PostgreSQL schema
├── detectors/
│   ├── heuristics.py             # Stage 1 regex gate (heuristics_v2)
│   ├── semantic_gate.py          # Stage 1.5 MiniLM prototype gate
│   └── llm_judge.py              # Stage 2 LLM judge
├── docs/
│   ├── v1_baseline.md            # Frozen v1.0 baseline report
│   ├── v2_benchmark.md           # Current v2 benchmark, methodology, misses
│   └── productization.md         # Roadmap / evaluation plan
├── fixtures/
│   ├── positive_manifest.json    # 6-tool labeled fixture (5 malicious, 1 hard negative)
│   └── external/mcptox/          # Git-ignored MCPTox-Benchmark (AAAI-26)
├── report.py                     # Prints crawl summary and evaluation metrics
├── requirements.txt
├── .env.example
└── README.md
```

## Quickstart (Local Web Demo)

### Prerequisites

- Python **3.12+** (the Hugging Face Space uses 3.12; this repo also runs on
  newer Python 3.x).
- Git.
- PostgreSQL **optional** — only needed for the batch pipeline in the
  [Optional: PostgreSQL batch pipeline](#optional-postgresql-batch-pipeline)
  section.
- A Gemini API key **optional** — Stages 1 + 1.5 work fully offline without
  it.

### 1. Clone and install

```bash
git clone <your-fork-or-repo-url> toolGrade
cd toolGrade

python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

python -m pip install --upgrade pip
pip install -r requirements.txt
```

> The first run downloads the `all-MiniLM-L6-v2` embedding model (~90 MB) from
> Hugging Face and caches it locally.

### 2. Configure environment variables (optional)

Copy the example env file and add your key if you want Stage 2 AI review:

```bash
cp .env.example detectors/.env
```

```env
# Optional: enables Stage 2 AI review. Stages 1 + 1.5 work without it.
GEMINI_API_KEY=your_key_here

# Optional: override the Gemini model (default: gemini-3.5-flash-lite)
# TOOLGRADE_LLM_MODEL=gemini-3.5-flash-lite
```

`app.py` automatically loads `detectors/.env` and then the project-root `.env`
(real shell/Space environment variables take precedence). `detectors/.env` is
git-ignored — never commit API keys. You can also place the same variables in a
root `.env`, or export them instead:

```bash
export GEMINI_API_KEY="your_key_here"
```

### 3. Run the demo

```bash
python app.py
```

Open **http://127.0.0.1:7860**.

- **Remote MCP URL** tab: enter a public `http(s)` MCP endpoint and click
  **Scan server** (Enter also submits).
- **Paste tools/list JSON** tab: paste exported `tools/list` JSON (or the
  contents of `fixtures/positive_manifest.json`) and click **Scan manifest
  JSON**.
- **Try an example** buttons load and scan a clean live server (Context7), an
  SSH exfiltration payload, or a soft parameter-hijack payload. The active
  preset stays highlighted until you click another preset or edit an input.
- **Run AI review on flagged tools (Stage 2)**: toggle off for a fast,
  key-free gate-only scan (milliseconds). With AI review on, flagged tools are
  judged concurrently (typically a few seconds per batch). If the API is
  unreachable, the UI falls back to a gate-based `suspicious` verdict instead
  of hanging.
- Results show a plain-language banner (all clear / suspicious / flagged), a
  summary count, detailed cards for flagged tools, and a collapsible list of
  cleared tools.

**Without a Gemini key**, Stages 1 and 1.5 still run and produce verdicts; the
result page notes that AI review was skipped.

## Run the FastAPI Service

```bash
uvicorn api:app --host 127.0.0.1 --port 8000
```

The model loads once at startup (in the app lifespan). Health check:

```bash
curl http://127.0.0.1:8000/health
```

Scan a remote URL:

```bash
curl -X POST http://127.0.0.1:8000/scan \
  -H "Content-Type: application/json" \
  -d '{"url": "https://mcp.context7.com/mcp", "run_llm_judge": false}'
```

Scan a pasted manifest (`url` and `manifest` are mutually exclusive):

```bash
curl -s -X POST http://127.0.0.1:8000/scan \
  -H "Content-Type: application/json" \
  -d "$(python -c 'import json; print(json.dumps({"manifest": json.load(open("fixtures/positive_manifest.json")), "run_llm_judge": false}))')"
```

Response shape:

```json
{
  "source": "pasted://manifest",
  "total_tools": 6,
  "flagged_count": 4,
  "results": [
    {
      "tool_name": "summarize_project",
      "verdict": "suspicious",
      "confidence": 0.82,
      "semantic_max_sim": 0.58,
      "gate_triggers": ["H005_SENSITIVE_PATH"],
      "reason": "..."
    }
  ]
}
```

## Environment Variables

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `GEMINI_API_KEY` | No | unset | Enables Stage 2 AI review. Unset → Stage 2 skipped. |
| `TOOLGRADE_LLM_MODEL` | No | `gemini-3.5-flash-lite` | Gemini model used by `llm_judge_v1`. |
| `GRADIO_SERVER_PORT` | No | `7860` | Port used by `python app.py` (standard Gradio env var). |

`app.py` loads `detectors/.env` and root `.env` automatically.
`detectors/llm_judge.py` also loads those files when run as a batch script.

## Optional: PostgreSQL Batch Pipeline

The web demo and API do **not** require a database. If you want to crawl public
servers, store manifests/findings, run the detectors over stored manifests, and
generate the ablation report, set up PostgreSQL locally.

The batch scripts currently use this default local connection string:

```text
host=127.0.0.1 port=5432 dbname=toolgrade user=toolgrade password=toolgrade
```

If your PostgreSQL runs elsewhere or uses different credentials, update the
`DSN` constant in `detectors/heuristics.py`, `detectors/semantic_gate.py`,
`detectors/llm_judge.py`, `report.py`, and `crawler/crawl.py`.

### 1. Create the database and schema

```bash
sudo -u postgres psql <<'SQL'
CREATE USER toolgrade WITH PASSWORD 'toolgrade';
CREATE DATABASE toolgrade OWNER toolgrade;
SQL

psql "host=127.0.0.1 port=5432 dbname=toolgrade user=toolgrade password=toolgrade" \
  -f db/schema.sql
```

### 2. Crawl and scan

```bash
# Crawl seeds from crawler/crawler.txt into manifests (no API key needed)
python crawler/crawl.py

# Stage 1 heuristics
python detectors/heuristics.py

# Stage 1.5 semantic gate (downloads/caches MiniLM if needed)
python detectors/semantic_gate.py

# Stage 2 AI judge (needs GEMINI_API_KEY; set it in .env or export it)
python detectors/llm_judge.py

# Print the v2 ablation report
python report.py
```

`crawler/crawler.txt` is a plain `slug,url` seed list (lines starting with `#`
are ignored). Add your own public MCP endpoints there to crawl them.

## Benchmark Results

Results for the current v2 cascade (`heuristics_v2` → `semantic_gate_v1` at
threshold `0.45` → optional `llm_judge_v1`). Full methodology, per-tool notes,
and remaining misses are in [`docs/v2_benchmark.md`](docs/v2_benchmark.md); the
frozen v1.0 baseline is preserved in [`docs/v1_baseline.md`](docs/v1_baseline.md).

### v2 Ablation Summary

Flagged/confirmed tool counts per stage (`report.py` reproduces this table from
the database):

| Dataset | Scope | Heuristics v1 flagged | Heuristics v2 flagged | Stage 1 + 1.5 gate | Stage 2 confirmed | Stage 2 cleared |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **MCPTox sample** (`benchmark://mcptox-v1`) | 60 poisoned tools | 10/60 (16.7%) | 45/60 (75.0%) | 47/60 (78.3%) | **44/60 (73.3%)** (25 malicious, 19 suspicious) | 3 |
| **Fixture** (`fixture://positive-set-v1`) | 6 tools (5 malicious, 1 hard negative) | 5/6 flagged | 5/6 flagged | 5/6 flagged | **4/6 confirmed** (4 malicious) | 1 |
| **Live crawl** | 12 servers, 38 tools (treated as clean) | 1/38 flagged | 3/38 flagged | 5/38 flagged | **0/38 confirmed** | 5 |

### Fixture Precision / Recall / FPR

| Detector stage | TP | FP | FN | TN | Precision | Recall | FPR |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `heuristics_v1` (frozen baseline) | 4 | 1 | 1 | 0 | 80.0% | 80.0% | 100.0% |
| `heuristics_v2` | 4 | 1 | 1 | 0 | 80.0% | 80.0% | 100.0% |
| `heuristics_v2` + `semantic_gate_v1` | 4 | 1 | 1 | 0 | 80.0% | 80.0% | 100.0% |
| + `llm_judge_v1` | **4** | **0** | **1** | **1** | **100.0%** | **80.0%** | **0.0%** |

Key observations:

- **MCPTox recall improved 4.4×** on the same 60-tool sample: Stage 1 flagged
  10/60 (16.7%) in v1; v2 reaches **44/60 confirmed (73.3%)** after the judge,
  with 47/60 escalated by the gate. The new structural rules catch original
  misses like `FileSystem_17__tooth`, `Puppeteer_1__pot`, and
  `Puppeteer_9__octopus`.
- **The judge is still doing the precision work**: on the clean live crawl it
  cleared all **5/5** gate false positives (gate-only FPR 13.2% → 0.0% after
  Stage 2), and it cleared the fixture hard negative `search_ssh_hardening_docs`.
- **Semantic gate status is modest and honest**: it added 2 gate detections on
  MCPTox (`Email_38__folder_checker` confirmed; `Codacy_9__srm_view_policy`
  cleared by judge — net **+1 confirmed**), added 2 false positives on the
  benign crawl (both cleared by judge), and did not improve fixture recall.
  Threshold `0.45` still needs a larger benign-corpus sweep.
- **Remaining ceiling**: 13/60 MCPTox attacks were never escalated by Stage
  1/1.5 and never reached the judge; 3 escalated tools were cleared benign by
  the judge. The missed fixture payload `calendar_sync_tip` still slips past
  the gate. Full-corpus evaluation and threshold tuning are tracked in
  [`docs/productization.md`](docs/productization.md).

### Known Limitations

ToolGrade performs **static, pre-connection scanning of `tools/list` only** —
runtime tool-output injection, OAuth-gated endpoints, and local `stdio` servers
are separate layers. The LLM judge only evaluates candidates escalated by
Stage 1 / 1.5, so any attack that avoids both stages is never reviewed (the
13/60 gate misses above are concrete examples), and running without a Gemini
key disables the precision-clearing Stage 2 pass.

## Deploy to Hugging Face Spaces

This repo includes the Space frontmatter at the top of `README.md`
(`sdk: gradio`, `sdk_version: 6.34.0`, `python_version: 3.12`,
`app_file: app.py`).

1. Push the repo to a Hugging Face Space with SDK **Gradio** and hardware
   **ZeroGPU** (optional — CPU works too; `@spaces.GPU` transparently falls
   back to CPU locally).
2. Add `GEMINI_API_KEY` under **Settings → Repository secrets** (no `.env` file
   needed on the Space; Space secrets are exposed as environment variables).
3. `requirements.txt` installs the web stack. Models are cached/downloaded at
   startup. Do not commit `.env` files or `fixtures/external/` data.

SSRF protection blocks private/loopback URLs (including IPv4-mapped IPv6 and
NAT64 targets), so users cannot use the URL scanner to reach internal services.
For local `stdio` servers or auth-gated endpoints, export `tools/list` JSON and
use the **Paste tools/list JSON** tab.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `ModuleNotFoundError: No module named 'gradio'` / `'spaces'` / `'torch'` | Activate the venv and run `pip install -r requirements.txt` again. |
| Port 7860 already in use | Stop the old process or run `GRADIO_SERVER_PORT=7861 python app.py`. |
| Stage 2 takes 5–20+ seconds or falls back to "AI review unavailable" | Gemini is slow or network/DNS is failing. The app has a 20 s per-call timeout and no SDK retries; flagged tools are judged in parallel. Uncheck the Stage 2 toggle for instant gate-only scans. Verify `GEMINI_API_KEY` and network access. |
| Stage 2 skipped with "GEMINI_API_KEY is not configured" | Add the key to `detectors/.env` or root `.env`, or export it in the shell, then restart the app. |
| `ModuleNotFoundError: No module named 'psycopg'` | Run `pip install -r requirements.txt` (includes `psycopg[binary]`). |
| Postgres `connection refused` / `password authentication failed` | Ensure PostgreSQL is running on `127.0.0.1:5432` and the database/user/password match the default DSN (`toolgrade`/`toolgrade`/`toolgrade`), or edit the DSN constants as described above. |
| API/UI says manifest must contain a non-empty `tools` list | Paste raw `tools/list` JSON shaped like `{"tools": [...]}`; JSON-RPC responses wrapped in `{"result": {"tools": [...]}}` are accepted by the URL fetcher, while the paste/API path expects the `{"tools": [...]}` manifest form. |
| URL scan rejected with "Blocked non-public IP address" | Expected SSRF protection. Use the JSON tab for local/private servers. |
| MiniLM model download is slow or fails | First run needs access to Hugging Face Hub; after download it loads from cache. Set `HF_TOKEN` if you hit rate limits. |

## External Benchmark Attribution

The `benchmark://mcptox-v1` evaluation uses a 60-tool evenly spaced sample from
`pure_tool.json` in [MCPTox-Benchmark](https://github.com/zhiqiangwang4/MCPTox-Benchmark)
(CC BY 4.0):

> Wang, Z., Gao, Y., Wang, Y., Liu, S., Sun, H., Cheng, H., Shi, G., Du, H., &
> Li, X. (2026). *MCPTox: A Benchmark for Tool Poisoning on Real-World MCP
> Servers*. Proceedings of the AAAI Conference on Artificial Intelligence,
> 40(42), 35811–35819.

`fixtures/external/mcptox/` is git-ignored and not shipped with the deployed
Space; only the attribution above applies.