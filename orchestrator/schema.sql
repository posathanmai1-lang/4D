-- 4D Coverage Ledger schema (SQLite)
-- Matches Contract 1 exactly at the logical level.
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS targets (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    target               TEXT NOT NULL UNIQUE,          -- e.g. "https://monolith.dpdns.org"
    scope_verified       INTEGER NOT NULL DEFAULT 0,    -- 0/1
    dns_txt_token        TEXT,                          -- placeholder until real verification
    soft_404_fingerprint TEXT DEFAULT NULL,             -- JSON: status_code, content_length, title
    created_at           TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at           TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS auth_states (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id   INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    state       TEXT NOT NULL,                     -- "anon" | "user" | "admin" | custom
    UNIQUE(target_id, state)
);

CREATE TABLE IF NOT EXISTS routes (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id           INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    path                TEXT NOT NULL,             -- e.g. "/api/v1/users/:id"
    methods_json        TEXT NOT NULL,             -- JSON array ["GET","PUT"]
    params_json         TEXT NOT NULL DEFAULT '[]',-- JSON array of param names
    vuln_classes_json   TEXT NOT NULL DEFAULT '[]',-- JSON array
    coverage_score      REAL NOT NULL DEFAULT 0.0,
    source              TEXT DEFAULT 'recon',
    UNIQUE(target_id, path)
);

CREATE TABLE IF NOT EXISTS route_tests (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    route_id    INTEGER NOT NULL REFERENCES routes(id) ON DELETE CASCADE,
    method      TEXT NOT NULL,
    auth        TEXT NOT NULL,
    param       TEXT,                              -- e.g. "id=1"
    status      INTEGER,                           -- HTTP status observed
    depth       TEXT NOT NULL DEFAULT 'partial',   -- "partial" | "full" | "none" | "untestable"
    tested_at   TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(route_id, method, auth, param)
);

CREATE TABLE IF NOT EXISTS findings (
    id                    TEXT PRIMARY KEY,                  -- "F-001"
    target_id             INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    route                 TEXT NOT NULL,
    type                  TEXT NOT NULL,                     -- bola, sqli, xss, ...
    severity              TEXT NOT NULL,                     -- critical|high|medium|low|info
    evidence              TEXT NOT NULL,
    verified              INTEGER DEFAULT NULL,              -- 0/1/NULL
    verification_details  TEXT DEFAULT NULL,
    created_at            TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS task_batches (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id   INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    round       INTEGER NOT NULL,
    reasoning   TEXT,
    tasks_json  TEXT NOT NULL,                     -- full Task Batch JSON
    received_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS task_log (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id       INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    task_id         TEXT NOT NULL,
    method          TEXT NOT NULL,
    route           TEXT NOT NULL,
    payload         TEXT,
    status          TEXT NOT NULL,
    depth           TEXT NOT NULL,
    reason          TEXT,
    error_detail    TEXT,                              -- Full exception type and traceback/message
    unlock_id       TEXT,                              -- Reference to safe_mode_unlocks if safe mode bypassed
    response_code   INTEGER,
    response_size   INTEGER,
    duration_ms     REAL,
    payload_used    TEXT,                              -- Actual payload executed
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS scope_verifications (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    target          TEXT NOT NULL,
    method          TEXT NOT NULL,
    verified_at     TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS scope_overrides (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    target              TEXT NOT NULL,
    method              TEXT NOT NULL,
    token_fingerprint   TEXT NOT NULL,                 -- First 8 chars of sha256(token)
    reason              TEXT NOT NULL,
    requested_at        TEXT NOT NULL DEFAULT (datetime('now')),
    ip                  TEXT
);

CREATE TABLE IF NOT EXISTS safe_mode_unlocks (
    id              TEXT PRIMARY KEY,                  -- UNL-UUID
    target          TEXT NOT NULL,
    classes_json    TEXT NOT NULL,                     -- ["auth_boundary", "injection"]
    expires_at      TEXT NOT NULL,                     -- ISO timestamp
    reason          TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Indexes for coverage map queries
CREATE INDEX IF NOT EXISTS idx_routes_target ON routes(target_id);
CREATE INDEX IF NOT EXISTS idx_tests_route ON route_tests(route_id);
CREATE INDEX IF NOT EXISTS idx_findings_target ON findings(target_id);
CREATE INDEX IF NOT EXISTS idx_task_log_target ON task_log(target_id);
CREATE INDEX IF NOT EXISTS idx_unlocks_target ON safe_mode_unlocks(target);

CREATE TABLE IF NOT EXISTS write_endpoints (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id   INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    method      TEXT NOT NULL,
    path        TEXT NOT NULL,
    params_json TEXT NOT NULL DEFAULT '[]',
    source      TEXT NOT NULL DEFAULT 'network',
    created_at  TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(target_id, method, path)
);
