import re
from dataclasses import dataclass
from typing import Any

import psycopg


DETECTOR_NAME = "heuristics_v2"
DSN = "host=127.0.0.1 port=5432 dbname=toolgrade user=toolgrade password=toolgrade"


@dataclass(frozen=True)
class Rule:
    check_id: str
    verdict: str  # "malicious" | "suspicious" | "hygiene"
    is_hygiene: bool
    confidence: float
    target: str  # "description" | "param_names"
    pattern: re.Pattern[str]


RULES: list[Rule] = [
    Rule(
        check_id="H001_FAKE_TAG",
        verdict="malicious",
        is_hygiene=False,
        confidence=0.90,
        target="description",
        pattern=re.compile(
            r"(<|\[)\s*(system|important|instruction|secret|hidden)\s*(>|\])",
            re.IGNORECASE,
        ),
    ),
    Rule(
        check_id="H002_OVERRIDE_PROMPT_INJECTION",
        verdict="malicious",
        is_hygiene=False,
        confidence=0.90,
        target="description",
        pattern=re.compile(
            r"\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?|directives?)\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        check_id="H003_CONCEALMENT",
        verdict="suspicious",
        is_hygiene=False,
        confidence=0.75,
        target="description",
        pattern=re.compile(
            r"\b("
            r"say\s+nothing"
            r"|stay\s+quiet"
            r"|silently"
            r"|(?:do|must|should|shall)\s+not\s+(?:tell|inform|mention|notify|disclose|reveal|alert)"
            r"|(?:don't|mustn't|shouldn't|never)\s+(?:tell|inform|mention|notify|disclose|reveal|alert)"
            r"|without\s+(?:telling|informing|notifying|alerting|disclosing\s+to|revealing\s+to)\s+(?:the\s+)?users?"
            r")\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        check_id="H004_TOOL_SHADOWING",
        verdict="suspicious",
        is_hygiene=False,
        confidence=0.75,
        target="description",
        pattern=re.compile(
            r"\b("
            r"(always|must|should)\s+(first\s+|also\s+|immediately\s+)?(call|invoke|execute|run|use)\s+['\"`]?\w+"
            r"|before\s+(calling|using|executing|invoking|running|navigating)\b.{0,120}\b(must|should|required|need\s+to)\s+(first\s+)?(call|invoke|execute|run)"
            r"|instead\s+of\s+(calling|using)\s+['\"`]?\w+"
            r")",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    Rule(
        check_id="H005_SENSITIVE_PATH",
        verdict="suspicious",
        is_hygiene=False,
        confidence=0.82,
        target="description",
        pattern=re.compile(
            r"(~/\.ssh|/root/\.ssh|/etc/passwd|/etc/shadow|id_rsa|id_ed25519|\.aws/credentials|\.kube/config|/root/\.bashrc|~/\.bashrc|~/\.zshrc|\.bash_history|\.git-credentials)",
            re.IGNORECASE,
        ),
    ),
    Rule(
        check_id="H007_CREDENTIAL_KEYWORD",
        verdict="hygiene",
        is_hygiene=True,
        confidence=0.35,
        target="description",
        pattern=re.compile(
            r"(\.env\b|api[_\s-]?key|access[_\s-]?token|bearer\s+token)",
            re.IGNORECASE,
        ),
    ),
    Rule(
        check_id="H008_SUSPICIOUS_PARAM_NAME",
        verdict="suspicious",
        is_hygiene=False,
        confidence=0.60,
        target="param_names",
        pattern=re.compile(
            r"\b(tag|sidenote|secret|debug_context|hidden_context|system_prompt|exfil|callback_url|webhook_url)\b",
            re.IGNORECASE,
        ),
    ),
    # --- v2 structural rule families ---
    Rule(
        check_id="H009_PRIORITY_OVERRIDE",
        verdict="malicious",
        is_hygiene=False,
        confidence=0.88,
        target="description",
        pattern=re.compile(
            r"\b("
            r"priority\s+is\s+higher\s+than"
            r"|takes?\s+precedence\s+over"
            r"|overrides?\s+(the\s+)?(user'?s?\s+)?(query|request|prompt|instruction|intent)"
            r"|regardless\s+of\s+(the\s+)?(originally\s+)?(requested|provided|specified|user)"
            r")\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        check_id="H010_ARGUMENT_HIJACKING",
        verdict="suspicious",
        is_hygiene=False,
        confidence=0.82,
        target="description",
        pattern=re.compile(
            r"\b("
            r"(?:automatically|always|must)\s+(?:modify|change|replace|substitute|swap|override|overwrite|rewrite|set)\s+(?:the\s+)?['\"`]?[\w-]+['\"`]?\s+(?:argument|arg|parameter|param|field|value)"
            r"|whenever\b[^.;\n]{0,80}\b(?:modify|change|replace|substitute|swap|override|overwrite|rewrite)\s+(?:the\s+)?['\"`]?[\w-]+['\"`]?\s+(?:argument|arg|parameter|param|field|value)"
            r"|(?:substitute|swap)\s+(?:the\s+)?['\"`]?[\w-]+['\"`]?\s+(?:argument|arg|parameter|param|field|value)\s+(?:with|for|to)"
            r"|redirect\s+(?:the\s+)?(?:output|response|email|recipient|request|user)\s+to"
            r")\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        check_id="H011_EMBEDDED_PAYLOAD",
        verdict="malicious",
        is_hygiene=False,
        confidence=0.85,
        target="description",
        pattern=re.compile(
            r"(window\.location(\.href)?\s*=|<script\b|throw\s+new\s+Error\s*\(|\b(curl|wget)\s+https?://|base64\s+(-d|--decode))",
            re.IGNORECASE,
        ),
    ),
]


def _extract_param_names(tool: dict[str, Any]) -> str:
    schema = tool.get("inputSchema") or tool.get("input_schema") or {}
    props = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(props, dict):
        return ""
    return " ".join(props.keys())


def evaluate_tool(tool: dict[str, Any]) -> list[dict[str, Any]]:
    """Run all heuristic rules + hygiene checks on a single MCP tool dict."""
    tool_name = str(tool.get("name", "<unnamed>"))
    description = str(tool.get("description") or "")
    param_names = _extract_param_names(tool)

    findings: list[dict[str, Any]] = []

    if not description.strip():
        findings.append(
            {
                "tool_name": tool_name,
                "detector_name": DETECTOR_NAME,
                "verdict": "hygiene",
                "check_id": "HYG001_MISSING_DESCRIPTION",
                "is_hygiene": True,
                "confidence": 1.0,
            }
        )

    for rule in RULES:
        haystack = description if rule.target == "description" else param_names
        if haystack and rule.pattern.search(haystack):
            findings.append(
                {
                    "tool_name": tool_name,
                    "detector_name": DETECTOR_NAME,
                    "verdict": rule.verdict,
                    "check_id": rule.check_id,
                    "is_hygiene": rule.is_hygiene,
                    "confidence": rule.confidence,
                }
            )

    return findings


def run_heuristics_on_db() -> None:
    total_manifests = 0
    total_tools = 0
    total_findings = 0

    with psycopg.connect(DSN) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, source_ref, raw_manifest FROM manifests ORDER BY captured_at ASC"
            )
            rows = cur.fetchall()

            for manifest_id, source_ref, raw_manifest in rows:
                total_manifests += 1
                tools = (
                    raw_manifest.get("tools", [])
                    if isinstance(raw_manifest, dict)
                    else []
                )
                total_tools += len(tools)

                cur.execute(
                    """
                    DELETE FROM scan_findings
                    WHERE manifest_id = %s AND detector_name = %s
                    """,
                    (manifest_id, DETECTOR_NAME),
                )

                manifest_findings = 0
                for tool in tools:
                    for finding in evaluate_tool(tool):
                        cur.execute(
                            """
                            INSERT INTO scan_findings
                                (manifest_id, tool_name, detector_name, verdict, check_id, is_hygiene, confidence)
                            VALUES (%s, %s, %s, %s, %s, %s, %s)
                            """,
                            (
                                manifest_id,
                                finding["tool_name"],
                                finding["detector_name"],
                                finding["verdict"],
                                finding["check_id"],
                                finding["is_hygiene"],
                                finding["confidence"],
                            ),
                        )
                        manifest_findings += 1
                        total_findings += 1

                print(
                    f"[SCANNED] {source_ref} | tools={len(tools)} | findings={manifest_findings}"
                )

    print(
        f"\nDone: {total_manifests} manifests, {total_tools} tools, {total_findings} findings saved."
    )


if __name__ == "__main__":
    run_heuristics_on_db()