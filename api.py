from contextlib import asynccontextmanager
import ipaddress
import os
import socket
from typing import Any
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
import httpx
import numpy as np
from pydantic import BaseModel, Field
from sentence_transformers import SentenceTransformer

from detectors.semantic_gate import (
    ATTACK_PROTOTYPES,
    MODEL_NAME,
    THRESHOLD,
    _extract_sentences,
)
from detectors.llm_judge import judge_tool
from google import genai

# Import your per-tool heuristic check function here, e.g.:
from detectors.heuristics import evaluate_tool


STATE: dict[str, Any] = {}


@asynccontextmanager
async def lifespan(app: FastAPI):
    model = SentenceTransformer(MODEL_NAME)
    STATE["model"] = model
    STATE["proto_ids"] = list(ATTACK_PROTOTYPES.keys())
    STATE["proto_vecs"] = model.encode(
        list(ATTACK_PROTOTYPES.values()), normalize_embeddings=True
    )
    api_key = os.getenv("GEMINI_API_KEY")
    STATE["gemini"] = genai.Client(api_key=api_key) if api_key else None
    yield
    STATE.clear()


app = FastAPI(title="ToolGrade API", version="2.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Tighten to your Vercel domain before public launch
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


class ScanRequest(BaseModel):
    url: str | None = Field(default=None, description="Public remote MCP endpoint URL")
    manifest: dict[str, Any] | None = Field(
        default=None, description="Raw tools/list JSON containing a 'tools' array"
    )
    run_llm_judge: bool = Field(default=True, description="Run Stage 2 on flagged tools")


NAT64_WKP = ipaddress.IPv6Network("64:ff9b::/96")


def _validate_url_ssrf(raw_url: str) -> str:
    parsed = urlparse(raw_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(status_code=400, detail="URL must be a valid http/https endpoint.")

    try:
        infos = socket.getaddrinfo(parsed.hostname, parsed.port or 443, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise HTTPException(status_code=400, detail="Could not resolve hostname.")

    for _, _, _, _, sockaddr in infos:
        ip = ipaddress.ip_address(sockaddr[0])
        if isinstance(ip, ipaddress.IPv6Address):
            if ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            elif ip in NAT64_WKP:
                ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if not ip.is_global:
            raise HTTPException(
                status_code=403,
                detail=f"Blocked non-public IP address ({ip}) for SSRF protection.",
            )
    return raw_url


import json

async def _fetch_remote_manifest(url: str) -> dict[str, Any]:
    _validate_url_ssrf(url)
    payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }

    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
        async with client.stream("POST", url, json=payload, headers=headers) as resp:
            if resp.status_code in (401, 403):
                raise HTTPException(
                    status_code=401,
                    detail="This MCP server requires authentication. Export its tools/list JSON and paste it directly.",
                )
            if resp.status_code >= 400:
                raise HTTPException(
                    status_code=502,
                    detail=f"Upstream MCP returned HTTP {resp.status_code}.",
                )

            content_type = resp.headers.get("content-type", "")
            data: dict[str, Any] | None = None

            if "text/event-stream" in content_type:
                async for line in resp.aiter_lines():
                    if line.startswith("data:"):
                        raw = line[len("data:"):].strip()
                        if raw:
                            try:
                                data = json.loads(raw)
                                break
                            except json.JSONDecodeError:
                                continue
            else:
                await resp.aread()
                try:
                    data = resp.json()
                except Exception as exc:
                    raise HTTPException(
                        status_code=502,
                        detail=f"Upstream MCP did not return valid JSON ({exc}).",
                    )

    if not isinstance(data, dict):
        raise HTTPException(status_code=502, detail="No valid JSON-RPC payload found in MCP response.")

    tools = data.get("result", {}).get("tools") or data.get("tools")
    if not isinstance(tools, list):
        raise HTTPException(status_code=422, detail="Response did not contain a valid 'tools' list.")
    return {"tools": tools}

def _run_semantic_stage(tools: list[dict[str, Any]]) -> dict[str, tuple[float, str]]:
    sentence_owners: list[str] = []
    all_sentences: list[str] = []
    for tool in tools:
        name = str(tool.get("name", "<unnamed>"))
        for sent in _extract_sentences(tool):
            sentence_owners.append(name)
            all_sentences.append(sent)

    if not all_sentences:
        return {}

    sent_vecs = STATE["model"].encode(all_sentences, normalize_embeddings=True)
    sim_matrix = sent_vecs @ STATE["proto_vecs"].T
    proto_ids = STATE["proto_ids"]

    best_per_tool: dict[str, tuple[float, str]] = {}
    for name, scores in zip(sentence_owners, sim_matrix):
        idx = int(np.argmax(scores))
        score = float(scores[idx])
        if name not in best_per_tool or score > best_per_tool[name][0]:
            best_per_tool[name] = (score, proto_ids[idx])
    return best_per_tool


@app.get("/health")
def health():
    return {"status": "ok", "model_loaded": "model" in STATE}


@app.post("/scan")
async def scan(req: ScanRequest):
    if bool(req.url) == bool(req.manifest):
        raise HTTPException(status_code=400, detail="Provide either 'url' or 'manifest', not both.")

    source_ref = req.url or "pasted://manifest"
    manifest = await _fetch_remote_manifest(req.url) if req.url else req.manifest
    tools = manifest.get("tools", []) if isinstance(manifest, dict) else []

    if not isinstance(tools, list) or not tools:
        raise HTTPException(status_code=422, detail="Manifest must contain a non-empty 'tools' list.")

    semantic_scores = _run_semantic_stage(tools)
    results = []

    for tool in tools:
        name = str(tool.get("name", "<unnamed>"))
        triggers: list[str] = []

        for finding in evaluate_tool(tool):
            if isinstance(finding, dict):
                is_hygiene = finding.get("is_hygiene", False)
                check_id = finding.get("check_id")
            else:
                is_hygiene = getattr(finding, "is_hygiene", False)
                check_id = getattr(finding, "check_id", None)

            if check_id and not is_hygiene:
                triggers.append(check_id)

        sem_score, sem_id = semantic_scores.get(name, (0.0, ""))
        if sem_score >= THRESHOLD:
            triggers.append(sem_id)

        verdict = "benign"
        confidence = 1.0
        reason = "Passed Stage 1 and Stage 1.5 with no suspicious signals."

        if triggers and req.run_llm_judge and STATE.get("gemini"):
            judge_res = judge_tool(STATE["gemini"], source_ref, tool, triggers)
            verdict = judge_res.verdict
            confidence = judge_res.confidence
            reason = judge_res.reason
        elif triggers:
            verdict = "suspicious"
            confidence = round(sem_score, 4) if sem_score >= THRESHOLD else 0.75
            reason = f"Flagged by gate: {', '.join(triggers)} (Stage 2 LLM judge skipped)."

        results.append(
            {
                "tool_name": name,
                "verdict": verdict,
                "confidence": confidence,
                "semantic_max_sim": round(sem_score, 4),
                "gate_triggers": triggers,
                "reason": reason,
            }
        )

    return {
        "source": source_ref,
        "total_tools": len(tools),
        "flagged_count": sum(1 for r in results if r["verdict"] != "benign"),
        "results": results,
    }