import psycopg

DSN = "host=127.0.0.1 port=5432 dbname=toolgrade user=toolgrade password=toolgrade"


def run_report() -> None:
    with psycopg.connect(DSN) as conn:
        with conn.cursor() as cur:
            # 1. Total tools per source_type
            cur.execute(
                """
                SELECT
                    source_type,
                    SUM(jsonb_array_length(raw_manifest->'tools')) AS total_tools
                FROM manifests
                WHERE jsonb_typeof(raw_manifest->'tools') = 'array'
                GROUP BY source_type
                ORDER BY source_type;
                """
            )
            totals = {row[0]: int(row[1]) for row in cur.fetchall()}

            # 2. Ablation counts per stage
            cur.execute(
                """
                SELECT
                    m.source_type,
                    COUNT(DISTINCT (sf.manifest_id, sf.tool_name))
                        FILTER (WHERE sf.detector_name = 'heuristics_v1' AND sf.is_hygiene = FALSE) AS h1,
                    COUNT(DISTINCT (sf.manifest_id, sf.tool_name))
                        FILTER (WHERE sf.detector_name = 'heuristics_v2' AND sf.is_hygiene = FALSE) AS h2,
                    COUNT(DISTINCT (sf.manifest_id, sf.tool_name))
                        FILTER (WHERE sf.detector_name IN ('heuristics_v2', 'semantic_gate_v1') AND sf.is_hygiene = FALSE) AS stage1_combined,
                    COUNT(DISTINCT (sf.manifest_id, sf.tool_name))
                        FILTER (WHERE sf.detector_name = 'llm_judge_v1' AND sf.verdict IN ('malicious', 'suspicious')) AS stage2_confirmed,
                    COUNT(DISTINCT (sf.manifest_id, sf.tool_name))
                        FILTER (WHERE sf.detector_name = 'llm_judge_v1' AND sf.verdict = 'benign') AS stage2_cleared
                FROM manifests m
                LEFT JOIN scan_findings sf ON sf.manifest_id = m.id
                GROUP BY m.source_type
                ORDER BY m.source_type;
                """
            )
            rows = cur.fetchall()

    print("\n## ToolGrade v2.0 Ablation Report\n")
    print("| Dataset | Total Tools | Heuristics v1 | Heuristics v2 | Stage 1 + 1.5 (Gate) | Stage 2 Confirmed | Stage 2 Cleared |")
    print("| :--- | :---: | :---: | :---: | :---: | :---: | :---: |")

    for source_type, h1, h2, s1_comb, s2_conf, s2_clear in rows:
        total = totals.get(source_type, 0)

        def fmt(count: int) -> str:
            pct = (count / total * 100) if total else 0.0
            return f"{count}/{total} ({pct:.1f}%)"

        print(
            f"| `{source_type}` | {total} | {fmt(h1)} | {fmt(h2)} | "
            f"{fmt(s1_comb)} | **{fmt(s2_conf)}** | {s2_clear} |"
        )

    print()


if __name__ == "__main__":
    run_report()