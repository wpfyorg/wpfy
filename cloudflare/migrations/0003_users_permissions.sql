PRAGMA foreign_keys = ON;

CREATE TABLE dashboard_users (
    email TEXT PRIMARY KEY,
    role TEXT NOT NULL CHECK(role IN ('owner','admin','operator','viewer')),
    server_ids_json TEXT NOT NULL DEFAULT '[]',
    created_at INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
