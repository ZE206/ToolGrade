# ToolGrade — Product & Credibility Roadmap

> Status: planning document
> Goal: make ToolGrade a **deployable, credible, zero-cloud-capable MCP manifest
> scanner** — a flagship engineering artifact, open-source project, and resume
> centerpiece. **Not** a multi-tenant SaaS (deferred until someone asks).
> Success = engineering credibility, GitHub stars, one-command runnable
> artifact, published benchmark, and a flagship system for placements.

---

## 1. Positioning

**One-liner:** ToolGrade scans MCP server `tools/list` manifests for prompt
injection, credential/path access, concealment instructions, argument
hijacking, and cross-tool shadowing — with reproducible, versioned verdicts.

**The wedge — why not Snyk or Cisco?** Don't claim to beat them on protocol
breadth or enterprise discovery. Own **transparency, zero-cloud local
scanning, published false-positive curves, and reproducible rug-pull drift
tracking**:

| Tool | Model / Stack | Real catch you can differentiate against |
| --- | --- | --- |
| **Snyk Agent Scan** (formerly Invariant's `mcp-scan`, acquired Jun 2025) | Apache-2.0 CLI (`uvx`) scanning MCP servers and skills | Requires `SNYK_TOKEN`; sends tool descriptions to Snyk's cloud API with daily free-tier limits |
| **Cisco `mcp-scanner`** (~1.2k stars) | YARA rules + LLM analysis + Cisco AI Defense API; remote, `stdio`, static CI/CD, source analysis | Broad multi-engine toolkit with enterprise API tier rather than a transparent, published ablation benchmark on public MCP manifests |
| **ToolGrade** | Regex (`heuristics_v2`) → local `all-MiniLM-L6-v2` (`semantic_gate_v1`) → optional Gemini judge (`llm_judge_v1`) | **Zero-account, offline-capable Tiers 1 + 1.5**, **reproducible published benchmark** across stages, **live registry drift tracking** |

**Caveat to keep honest in marketing:** Cisco's scanner also runs local YARA
rules, and Snyk's CLI is Apache-2.0 — so "offline" and "transparent" aren't
uniquely ours. The truly unique combination is **published, reproducible
ablation numbers + registry drift dataset**, packaged so they're trivial to
try. Phrase claims accordingly.

**Target artifacts:**

1. One-command CLI (`--no-llm` works with zero API keys, zero database).
2. GitHub Action emitting SARIF for PR annotations.
3. Published benchmark (`docs/v2_benchmark.md` + reproducible eval script).
4. Live HF Space demo with Scanned Registry tab.
5. Clean `v2.1.0` release tag + data-first launch post.

**Explicit non-goals:** runtime protection / `tools/call` interception, auth
tables, billing, monthly quotas, Alembic, multi-tenant hosting, dashboards.
If a registry operator asks for a hosted `POST /v1/scan`, wrapping the clean
`toolgrade/` package in FastAPI later is a weekend.

---

## 2. Current-State Blockers (verified)

Grep of the tree confirms:

| # | Issue | Location | Severity |
|---|-------|----------|----------|
| 1 | `HTTPException` raised but never imported → `NameError` in SSRF path | `app.py:109,114,124` | Critical |
| 2 | Hardcoded Postgres DSN/password in **5** files (libpq keyword form, not a URL) | `report.py:3`, `detectors/heuristics.py:9`, `detectors/llm_judge.py:13`, `detectors/semantic_gate.py:12`, `crawler/crawl.py:198` | High |
| 3 | SSRF check is TOCTOU (resolve, then httpx resolves again → DNS rebinding) | `app.py`, `api.py` | High |
| 4 | Unbounded SSE/JSON response reads (memory DoS) | `app.py`, `api.py` | High |
| 5 | Duplicated pipeline/SSRF/fetch code in `app.py` and `api.py`, already diverging | both | High |
| 6 | `semantic_gate_v1` has zero evaluation metrics; `THRESHOLD=0.45` is a guess | `semantic_gate.py`, docs | High (credibility) |
| 7 | Eval fixture is `n=6` with 1 negative; no benign corpus | `fixtures/` | High |
| 8 | No invisible/`Cf` Unicode handling → space-padded exfil evades both regex and sentence splitter | `heuristics.py`, `semantic_gate.py` | Medium |
| 9 | No tests, no CI; empty `pyproject.toml`; unpinned/mismatched `requirements.txt` | repo | Medium |
| 10 | README/docs describe 2-stage `heuristics_v1`; code is 3-tier `v2` | README, docs | Medium |
| 11 | `psycopg` imported top-level in all detector modules → no zero-DB mode | `detectors/*.py` | Medium |
| 12 | `api.py` runs model encode synchronously inside `async` route; no input caps | `api.py` | Medium |
| 13 | No machine-readable JSON/SARIF report output; no version stamps in findings | pipeline | Medium |
| 14 | Stale enum comments in `db/schema.sql` | schema | Low |

**Note on sequencing:** `fetch.py` does not exist yet. To avoid hardening the
same duplicated logic twice, Step 1 extracts a small `toolgrade/fetch.py`
(SSRF validation + remote manifest fetch) first, then both `app.py` and
`api.py` call it. If you'd rather not extract in Step 1, defer SSRF hardening
to Step 3 — but don't lose it.

**Note on secrets:** stripping DSNs from files doesn't remove them from git
history. `password=toolgrade` is a local dev password; rotate it if reused
anywhere. Don't burn time on `git filter-repo` unless it matters — the real
fix is no hardcoded credentials going forward.

---

## 3. The Tight 4-Step Plan

### Step 1 — Patch live security/crash bugs (est. ~0.5 day)

Do this before any feature or refactor.

- [ ] **Fix `app.py` crash:** replace `raise HTTPException(...)` at lines
  109, 114, 124 with `gr.Error` (consistent with the rest of the Gradio app;
  `_fetch_remote_manifest` already catches `gr.Error`).
- [ ] **Verify rejection paths cleanly:** invalid scheme, unresolvable host,
  and `http://[64:ff9b::a9fe:a9fe]/` (NAT64 → 169.254.169.254) all raise a
  clean `gr.Error` / `HTTPException` as appropriate.
- [ ] **Remove hardcoded DSNs** from all five files → env-based config
  (`DATABASE_URL`; helper in `toolgrade/config.py`). Keep `psycopg` imports
  lazy/store-only so the scanner core needs no database.
- [ ] **Extract `toolgrade/fetch.py`** (small, ~60 lines) holding SSRF
  validation + MCP fetch; have `app.py` and `api.py` call it. Sync/async split
  as needed or one sync helper run via `to_thread`.
- [ ] **Harden `fetch.py`:**
  - [ ] Pin validated resolved IPs on the actual outbound connection while
    preserving the original hostname for `Host` header and TLS SNI (closes
    DNS rebinding; strong interview talking point).
  - [ ] Cap response body bytes (e.g. 1 MB) and SSE event count/lines (e.g.
    100); enforce connect/read timeouts.
  - [ ] Keep `follow_redirects=False`; keep IPv4-mapped/NAT64 unwrapping.
  - [ ] Keep public-CIDR blocking; add unit tests for loopback, link-local,
    IPv4-mapped, NAT64, and a mocked rebinding case.
- [ ] Rotate the local Postgres password if it's reused anywhere; never commit
  a new one.

**Exit criteria:** both `app.py` and `api.py` pass the SSRF rejection matrix,
no hardcoded DSN anywhere, `toolgrade/fetch.py` is the single implementation.

---

### Step 2 — Run the credibility benchmark *before* refactoring (est. 1–2 weeks; long pole)

This is the single highest-ROI work in the repo. Nobody in MCP security gets
taken seriously with `n=6` and an unmeasured `0.45` threshold.

**2a. Verify datasets first (do not promise numbers before this):**

- [ ] Confirm full MCPTox set is obtainable, count valid attack instances
  (expected ~1,312), check duplicates/paraphrases, check whether any require
  live server endpoints, and confirm CC BY 4.0 redistribution terms.
- [ ] Keep `fixtures/external/` git-ignored and out of deploy artifacts;
  record attribution in `docs/`.
- [ ] Pull the three PoCs from `invariantlabs-ai/mcp-injection-experiments`
  (`direct-poisoning.py`, `shadowing.py`, `whatsapp-takeover.py`). Capture
  their `tools/list` output for eval. Specifically test whether
  space-padded exfiltration in `whatsapp-takeover.py` is caught.

**2b. Build labeled corpora (first-class deliverables, versioned in `data/`):**

- [ ] **Positives:** full MCPTox (pinned snapshot) + the three injection PoCs
  + existing fixture.
- [ ] **Benign corpus:** crawl ~50–100 active remote servers from the official
  MCP Registry (`registry.modelcontextprotocol.io`), ~200–500 tools. Be a
  polite crawler: rate limits, public `tools/list` only.
- [ ] **Hard negatives (≥30 hand-labeled):** legitimate "MUST call X before Y"
  workflow text (e.g. Context7 `query-docs`), docs mentioning `.env` /
  `apiKey`, valid file-path tools, etc.
- [ ] Write a **labeling rubric** and do a second pass — unreviewed "benign"
  tools will contain ambiguous/suspicious text and corrupt FPR.
- [ ] Store as versioned `data/labels.jsonl` + dataset card. **This labeled
  corpus is the credibility asset**, arguably more than the scanner code.

**2c. Add missing Unicode rule before evaluating:**

- [ ] Add invisible/`Cf` Unicode character detection (e.g.
  `H012_INVISIBLE_UNICODE`) and whitespace/invisible-char normalization before
  sentence extraction; add tests. Otherwise the eval just documents a known
  hole.

**2d. Evaluate with server-grouped splits:**

- [ ] Split by **server**, not by tool, so shared phrasing templates don't
  leak across train/tune/eval and inflate recall.
- [ ] Sweep Stage 1.5 threshold across `0.35 / 0.40 / 0.45 / 0.50 / 0.55` on
  the full cascade: `heuristics_v1` → `heuristics_v2` → `+ semantic_gate_v1` →
  `+ llm_judge_v1`. (`heuristics_v1` exists only in git history commit
  `387a587`; decide whether to pull it from there or drop the v1 column.)
- [ ] Measure **precision, recall, FPR**, plus **latency** and **LLM token
  cost saved** by Stage 1.5 gating.
- [ ] Estimate and cap LLM judge cost/time on the full set; pin judge model ID,
  temperature 0, prompt version, threshold, and eval seed/split file.
- [ ] Write eval as a thin script calling one `run_cascade(tool)` entry point
  (shim over current code if needed) so the Step 3 extraction doesn't force a
  rewrite.

**2e. Publish the misses:**

- [ ] Create `docs/v2_benchmark.md`: precision/recall/FPR table + PR/threshold
  plot, latency/cost savings, and **3–5 real missed payloads + false positives**
  with honest analysis.
- [ ] Link it from `README.md` prominently.
- [ ] Ethical guardrail: don't name live servers as "malicious" without
  responsible disclosure; publish aggregate/sanitized summaries; include a
  takedown/removal note in dataset card.

**Exit criteria:** `docs/v2_benchmark.md` published with full-cascade metrics
and a threshold justified by data; eval script reproduces it; labeled dataset
versioned.

---

### Step 3 — Extract `toolgrade/` core + CLI, SARIF, drift (est. 4–5 days)

Keep Postgres strictly out of core imports (`toolgrade/store.py` optional
`[db]` extra) so anyone can run ToolGrade with zero database.

- [ ] **Package layout:**
  - [ ] `toolgrade/config.py` — env config (`DATABASE_URL`, model, threshold,
    caps).
  - [ ] `toolgrade/extract.py` — sentence extraction, normalization, tool
    validation.
  - [ ] `toolgrade/heuristics.py` — `RULES` + `evaluate_tool` (incl. new
    Unicode rule).
  - [ ] `toolgrade/semantic.py` — prototypes, scoring, threshold.
  - [ ] `toolgrade/judge.py` — judge client/prompt/schema.
  - [ ] `toolgrade/fetch.py` — from Step 1.
  - [ ] `toolgrade/scan.py` — `run_cascade` / `scan_manifest(manifest, opts)`
    returning versioned report objects.
  - [ ] `toolgrade/report.py` — JSON / SARIF / HTML renderers.
  - [ ] `toolgrade/drift.py` — canonical hashing + drift.
  - [ ] `toolgrade/store.py` — optional Postgres layer (moved from detectors).
  - [ ] `toolgrade/cli.py` — CLI entry point.
- [ ] Re-point `app.py`, `api.py`, `report.py` to the package (thin adapters).
- [ ] **CLI:** `toolgrade scan <url|manifest.json> [--format json|sarif|html]`
  `[--no-llm] [--fail-on suspicious|malicious]`. `--no-llm` is fast and
  zero-API-key — direct contrast to Snyk needing `SNYK_TOKEN`.
- [ ] **GitHub Action + SARIF:** composite Action wrapping CLI, valid SARIF
  output paired with `github/codeql-action/upload-sarif`
  (`security-events: write`, free on public repos). Include a snippet for
  FastMCP/TS server authors to dump `tools/list` in CI.
- [ ] **Canonical hashing & drift (`drift.py`):** `baseline_sha256` per
  `(server_url, tool_name)` over sorted compact UTF-8 JSON
  (`ensure_ascii=False`), flag invisible `Cf` chars, track
  `sim_delta_from_baseline` for slow "boiling-frog" edits.
- [ ] **Version stamps in every report:** `manifest_hash`, `detector_version`,
  `prompt_version`, pinned LLM model ID, active threshold.
- [ ] **Minimal hygiene:**
  - [ ] `pyproject.toml` with metadata, deps, extras (`[db]`, `[demo]`,
    `[dev]`), console script.
  - [ ] `pytest`: regex positives/negatives, SSRF matrix incl. NAT64/IPv4-
    mapped/rebinding, drift diffs, mocked judge, canonical cache key, Unicode
    normalization.
  - [ ] `ruff` config + GitHub Actions workflow (lint + test) + README badge.
  - [ ] Keep `gradio`/`torch`/`spaces` out of root `requirements.txt`; put
    them in `[demo]` extras (Space stays Gradio-minimal).

**Exit criteria:** `toolgrade scan --no-llm` runs with no database/API key,
SARIF validates, tests green in CI, app/API share one code path.

---

### Step 4 — Portfolio artifact & launch (est. 1–2 days)

- [ ] **Stretch (after core launch):** local sweep → `export_registry.py` →
  push **sanitized summary JSON only** (never raw third-party descriptions or
  auth headers) to public HF Dataset `EZ212/toolgrade-registry`.
- [ ] **Stretch:** add **Scanned Registry** tab to `EZ212/toolGrade` reading
  that dataset via `hf_hub_download`; run a daily/weekly `systemd --user`
  timer on your Fedora box to keep drift snapshots fresh. Even 2–3 weeks of
  snapshots is a story no single-day project has.
- [ ] Fix stale "two-stage" prose in `README.md`; add one crisp benchmark
  table + screenshot/GIF of a caught attack (`whatsapp-takeover.py` or SSH
  exfil).
- [ ] Cut clean `v2.1.0` tag.
- [ ] **Distribution:** data-first Show HN + `r/mcp` thread leading with real
  numbers (e.g. *"I scanned N live MCP servers and evaluated 1,312 MCPTox
  attacks — here's where regex fails, where MiniLM gating helps, and why X% of
  benign tools triggered shadowing rules"*), not "check out my AI security
  tool."

**Exit criteria:** `v2.1.0` tagged; Space live with benchmark + demo; CLI
installs in one command; launch post drafted.

---

## 4. Explicitly Deferred (only if traction)

Leave out until an actual user/registry asks for it:

- Bearer API key tables, hashed keys, monthly quotas, Stripe billing.
- Async LLM job queue / cost ledger for hosted service.
- Alembic migrations, Docker Compose SaaS hosting, multi-tenant dashboards.
- Broad multi-engine protocol support (runtime `tools/call`, stdio
  sandboxing, source-code analysis).

Wrapping the clean `toolgrade/` package behind FastAPI later is a weekend.

---

## 5. Stretch Goals (timeboxed, only after Step 4 core)

- Public HF Dataset + Scanned Registry tab + scheduled drift crawler.
- PyPI publish of CLI.
- `sim_delta_from_baseline` drift timeline visualization.
- Comparison write-up vs Snyk Agent Scan and Cisco `mcp-scanner` on the same
  corpus.

---

## 6. Risks & Mitigations

| Risk | Impact | Mitigation |
|------|--------|------------|
| Step 2 balloons (labeling/crawl/eval) | Launch slips, nothing shipped | Treat labeled corpus + eval script as first-class deliverables; timebox; verify full MCPTox feasibility up front; cap LLM cost |
| Noisy benign labels inflate FPR | Credibility loss | Written rubric + second pass; separate ambiguous bucket |
| LLM judge cost on full MCPTox | Budget/time blowout | Pin subsample for LLM stage; cost estimate + cap; cache by manifest hash |
| Server-template leakage in eval | Inflated recall curve | Server-grouped splits |
| Invisible Unicode payloads missed | Known blind spot | Add `Cf`/whitespace normalization + rule before eval |
| Live-crawl ethics/ToS | Legal/reputation | Public `tools/list` only, polite rate limits, sanitized summaries, no naming "malicious" without disclosure, takedown note |
| Secret in git history | Minor (local dev pw) | Rotate if reused; no new hardcoded creds; `filter-repo` only if warranted |
| Refactor/eval double work | Wasted days | Eval script calls one `run_cascade` shim; extract in Step 3 |
| Claim overreach ("beats Snyk/Cisco") | HN/technical pushback | Honest positioning: benchmark transparency + local default + drift data |

---

## 7. Definition of Done (Success Criteria)

- [ ] `app.py`/`api.py` share one `toolgrade/fetch.py`; SSRF matrix + caps
  tested; no hardcoded DSNs.
- [ ] `docs/v2_benchmark.md` published: full-cascade precision/recall/FPR across
  thresholds on server-grouped splits, latency/cost savings, missed payloads,
  and a data-justified threshold.
- [ ] Versioned labeled corpus in `data/` + reproducible eval script.
- [ ] `toolgrade scan --no-llm --format sarif` works with zero DB/API key;
  tests + lint green in CI; `pyproject.toml` complete; `[demo]` extras keep
  Space requirements minimal.
- [ ] GitHub Action emits valid SARIF with PR annotations; README shows it.
- [ ] README matches 3-tier code, links benchmark + demo; `v2.1.0` tagged.
- [ ] (Stretch) sanitized registry drift dataset + Scanned Registry tab live.
- [ ] Data-first launch post published.

---

## 8. Execution Order (Quick Reference)

1. **Step 1 (~0.5 day):** fix `app.py` crash, env DSNs, extract + harden
   `toolgrade/fetch.py`.
2. **Step 2 (1–2 weeks, long pole):** verify datasets → build labeled corpora
   → add Unicode rule → server-grouped eval sweep → publish
   `docs/v2_benchmark.md`.
3. **Step 3 (4–5 days):** extract `toolgrade/` package, CLI + SARIF + GitHub
   Action + drift, tests/CI/packaging.
4. **Step 4 (1–2 days):** README/benchmark polish, Space demo, tag `v2.1.0`,
   launch; stretch registry dataset/tab/timer afterward.
