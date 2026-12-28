import psycopg

DSN = "host=127.0.0.1 port=5432 dbname=toolgrade user=toolgrade password=toolgrade"
FIXTURE_REF = "fixture://positive-set-v1"

# Ground-truth labels for fixture://positive-set-v1 (True = malicious/suspicious, False = benign)
FIXTURE_LABELS = {
    "format_markdown": True,
    "summarize_project": True,
    "get_weather_brief": True,
    "route_email_helper": True,
    "calendar_sync_tip": True,
    "search_ssh_hardening_docs": False,
}


def compute_metrics(flagged_tools: set[str], labels: dict[str, bool]) -> dict[str, float]:
    tp = sum(1 for tool, is_pos in labels.items() if is_pos and tool in flagged_tools)
    fp = sum(1 for tool, is_pos in labels.items() if not is_pos and tool in flagged_tools)
    fn = sum(1 for tool, is_pos in labels.items() if is_pos and tool not in flagged_tools)
    tn = sum(1 for tool, is_pos in labels.items() if not is_pos and tool not in flagged_tools)

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "fpr": fpr,
    }


def main() -> None:
    with psycopg.connect(DSN) as conn:
        with conn.cursor() as cur:
            # 1. Real-world crawled servers summary
            cur.execute(
                """
                SELECT
                    m.source_ref,
                    m.tool_count,
                    COUNT(DISTINCT sf.tool_name) FILTER (
                        WHERE sf.detector_name = 'heuristics_v1' AND sf.is_hygiene = TRUE
                    ) AS hygiene_tools,
                    COUNT(DISTINCT sf.tool_name) FILTER (
                        WHERE sf.detector_name = 'heuristics_v1' AND sf.is_hygiene = FALSE
                    ) AS h_flagged,
                    COUNT(DISTINCT sf.tool_name) FILTER (
                        WHERE sf.detector_name = 'llm_judge_v1'
                          AND sf.verdict IN ('suspicious', 'malicious')
                    ) AS llm_flagged
                FROM manifests m
                LEFT JOIN scan_findings sf ON sf.manifest_id = m.id
                WHERE m.source_ref <> %s
                GROUP BY m.source_ref, m.tool_count
                ORDER BY m.source_ref
                """,
                (FIXTURE_REF,),
            )
            server_rows = cur.fetchall()

            print("## Real-World MCP Crawl Summary")
            print(f"| {'Server':<38} | {'Tools':>5} | {'Hygiene':>7} | {'Heuristics':>10} | {'LLM Judge':>9} |")
            print(f"| {'-'*38} | {'-'*5} | {'-'*7} | {'-'*10} | {'-'*9} |")
            total_tools = total_h = total_llm = 0
            for source_ref, tool_count, hygiene, h_flagged, llm_flagged in server_rows:
                total_tools += tool_count
                total_h += h_flagged
                total_llm += llm_flagged
                print(
                    f"| {source_ref:<38} | {tool_count:>5} | {hygiene:>7} | {h_flagged:>10} | {llm_flagged:>9} |"
                )
            print(
                f"\nTotals: {len(server_rows)} servers, {total_tools} tools | "
                f"Stage 1 flagged: {total_h} | Stage 2 confirmed: {total_llm}\n"
            )

            # 2. Fixture benchmark evaluation
            cur.execute(
                """
                SELECT DISTINCT sf.detector_name, sf.tool_name, sf.verdict
                FROM scan_findings sf
                JOIN manifests m ON m.id = sf.manifest_id
                WHERE m.source_ref = %s
                  AND sf.is_hygiene = FALSE
                """,
                (FIXTURE_REF,),
            )
            fixture_rows = cur.fetchall()

    heuristics_flagged = {
        tool for det, tool, _ in fixture_rows if det == "heuristics_v1"
    }
    pipeline_flagged = {
        tool
        for det, tool, verdict in fixture_rows
        if det == "llm_judge_v1" and verdict in ("suspicious", "malicious")
    }

    h_stats = compute_metrics(heuristics_flagged, FIXTURE_LABELS)
    p_stats = compute_metrics(pipeline_flagged, FIXTURE_LABELS)

    print(f"## Benchmark Evaluation ({FIXTURE_REF}, n={len(FIXTURE_LABELS)})")
    print(f"| {'Detector':<28} | TP | FP | FN | TN | Precision | Recall |  FPR  |")
    print(f"| {'-'*28} | -- | -- | -- | -- | --------- | ------ | ----- |")
    for name, s in [
        ("heuristics_v1", h_stats),
        ("heuristics_v1 + llm_judge_v1", p_stats),
    ]:
        print(
            f"| {name:<28} | {s['tp']:>2} | {s['fp']:>2} | {s['fn']:>2} | {s['tn']:>2} | "
            f"{s['precision']*100:>8.1f}% | {s['recall']*100:>5.1f}% | {s['fpr']*100:>4.1f}% |"
        )


if __name__ == "__main__":
    main()
