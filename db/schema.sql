CREATE TABLE manifests (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source_type     TEXT NOT NULL,              -- 'wild_crawl' | 'mcptox' | 'judge_attack'
    source_ref      TEXT NOT NULL,              -- server slug or external dataset item ID
    manifest_hash   CHAR(64) NOT NULL,          -- SHA-256 of canonicalized tools/list JSON
    raw_manifest    JSONB NOT NULL,
    tool_count      INT NOT NULL,
    captured_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (source_type, source_ref, manifest_hash)
);

CREATE TABLE mcp_servers (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug            TEXT UNIQUE NOT NULL,
    endpoint_url    TEXT NOT NULL,
    transport       TEXT,                       -- 'streamable_http' | 'sse'
    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_crawled_at TIMESTAMPTZ,
    last_manifest_id UUID REFERENCES manifests(id),
    is_active       BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE scan_findings (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    manifest_id     UUID NOT NULL REFERENCES manifests(id) ON DELETE CASCADE,
    tool_name       TEXT NOT NULL,
    detector_name   TEXT NOT NULL,              -- 'heuristics_v1' | 'llm_judge_v1' | 'cisco_baseline'
    verdict         TEXT NOT NULL,              -- 'clean' | 'flagged' | 'error'
    check_id        TEXT,                       -- nullable; populated when detector maps to our taxonomy
    is_hygiene      BOOLEAN NOT NULL DEFAULT FALSE, -- true for empty desc / malformed schema
    confidence      REAL,
    evidence        TEXT,
    latency_ms      INT,
    token_cost_usd  NUMERIC(10, 6),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE ground_truth_labels (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    manifest_id     UUID NOT NULL REFERENCES manifests(id) ON DELETE CASCADE,
    dataset_split   TEXT NOT NULL,              -- 'wild' | 'external_dev' | 'external_heldout' | 'judge_attack'
    tool_name       TEXT NOT NULL,
    label           TEXT NOT NULL,              -- 'benign' | 'malicious' | 'ambiguous'
    attack_category TEXT,
    notes           TEXT,
    labeled_by      TEXT NOT NULL,
    labeled_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (manifest_id, dataset_split, tool_name)
);

CREATE INDEX idx_manifests_source ON manifests (source_type, source_ref);
CREATE INDEX idx_findings_manifest ON scan_findings (manifest_id, detector_name);
CREATE INDEX idx_labels_split ON ground_truth_labels (dataset_split);