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
CREATE TABLE IF NOT EXISTS write_tickets (
    ticket TEXT PRIMARY KEY,
    capture TEXT NOT NULL REFERENCES inventory_captures,
    stripe TEXT NOT NULL,
    generation INTEGER NOT NULL,
    slot INTEGER NOT NULL,
    node TEXT NOT NULL,
    delivery_node TEXT NOT NULL,
    expected_digest TEXT NOT NULL,
    expected_bytes_hex TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('delivering','uncertain','delivered')),
    delivery TEXT,
    receipt TEXT,
    message TEXT,
    prior TEXT,
    evidence TEXT,
    FOREIGN KEY(stripe, generation) REFERENCES stripe_generations,
    UNIQUE(capture, delivery_node)
);
CREATE TABLE IF NOT EXISTS node_counterparties (
    node TEXT PRIMARY KEY,
    mutating_capacity INTEGER NOT NULL DEFAULT 0 CHECK(mutating_capacity BETWEEN 0 AND 1),
    restorer_capacity INTEGER NOT NULL DEFAULT 0 CHECK(restorer_capacity BETWEEN 0 AND 1)
);
CREATE TABLE IF NOT EXISTS node_reservations (
    ticket TEXT PRIMARY KEY REFERENCES write_tickets,
    node TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('restorer','mutating'))
);
