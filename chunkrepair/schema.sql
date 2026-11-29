CREATE TABLE IF NOT EXISTS stripe_generations (
    stripe TEXT NOT NULL,
    generation INTEGER NOT NULL,
    data_count INTEGER NOT NULL CHECK(data_count BETWEEN 2 AND 8),
    size INTEGER NOT NULL CHECK(size > 0),
    artifact_digest TEXT NOT NULL,
    manifest_fingerprint TEXT NOT NULL,
    PRIMARY KEY(stripe, generation)
);
CREATE TABLE IF NOT EXISTS stripe_slots (
    stripe TEXT NOT NULL,
    generation INTEGER NOT NULL,
    slot INTEGER NOT NULL,
    node TEXT NOT NULL,
    expected_digest TEXT NOT NULL,
    PRIMARY KEY(stripe, generation, slot),
    UNIQUE(stripe, generation, node),
    FOREIGN KEY(stripe, generation) REFERENCES stripe_generations
);
CREATE TABLE IF NOT EXISTS fragment_observations (
    stripe TEXT NOT NULL,
    generation INTEGER NOT NULL,
    slot INTEGER NOT NULL,
    sequence INTEGER NOT NULL,
    node TEXT NOT NULL,
    bytes_hex TEXT,
    PRIMARY KEY(stripe, generation, slot, sequence),
    FOREIGN KEY(stripe, generation, slot) REFERENCES stripe_slots
);
CREATE TABLE IF NOT EXISTS inventory_captures (
    capture TEXT PRIMARY KEY,
    stripe TEXT NOT NULL,
    generation INTEGER NOT NULL,
    status TEXT NOT NULL,
    trusted_slots INTEGER NOT NULL,
    fingerprint TEXT NOT NULL,
    FOREIGN KEY(stripe, generation) REFERENCES stripe_generations
);
CREATE TABLE IF NOT EXISTS capture_findings (
    capture TEXT NOT NULL REFERENCES inventory_captures,
    slot INTEGER NOT NULL,
    node TEXT NOT NULL,
    sequence INTEGER,
    finding TEXT NOT NULL,
    bytes_hex TEXT,
    PRIMARY KEY(capture, slot)
);
CREATE TABLE IF NOT EXISTS repair_decisions (
    capture TEXT PRIMARY KEY REFERENCES inventory_captures,
    status TEXT NOT NULL,
    repaired_slot INTEGER,
    artifact_digest TEXT,
    bytes_hex TEXT,
    explanation TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS publication_grants (
    grant_id TEXT PRIMARY KEY,
    stripe TEXT NOT NULL,
    generation INTEGER NOT NULL,
    principal TEXT NOT NULL,
    purpose TEXT NOT NULL CHECK(purpose IN ('artifact','diagnostic')),
    revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)),
    FOREIGN KEY(stripe, generation) REFERENCES stripe_generations
);
CREATE TABLE IF NOT EXISTS published_artifacts (
    publication TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL REFERENCES publication_grants,
    capture TEXT NOT NULL REFERENCES inventory_captures,
    content TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS published_diagnostics (
    publication TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL REFERENCES publication_grants,
    capture TEXT NOT NULL REFERENCES inventory_captures,
    content TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS writeback_orders (
    order_id TEXT PRIMARY KEY,
    stripe TEXT NOT NULL,
    generation INTEGER NOT NULL,
    slot INTEGER NOT NULL,
    target_node TEXT NOT NULL,
    target_path TEXT NOT NULL,
    bytes_hex TEXT NOT NULL,
    expected_digest TEXT NOT NULL,
    capture TEXT NOT NULL,
    status TEXT NOT NULL,
    historical TEXT NOT NULL CHECK(historical IN ('proven','unknown','none')),
    spare_node TEXT,
    spare_path TEXT,
    evidence_id TEXT,
    updated_seq INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS writeback_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id TEXT NOT NULL,
    event TEXT NOT NULL,
    detail TEXT NOT NULL,
    FOREIGN KEY(order_id) REFERENCES writeback_orders
);
CREATE TABLE IF NOT EXISTS spare_admissions (
    shift TEXT NOT NULL,
    spare_node TEXT NOT NULL,
    order_id TEXT NOT NULL,
    assigned_seq INTEGER NOT NULL,
    PRIMARY KEY(shift, spare_node)
);
