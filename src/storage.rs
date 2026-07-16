use crate::types::{EventId, StoredEvent};
use rusqlite::params;
use std::path::Path;

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS device_identity (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    device_id   TEXT NOT NULL,
    public_key  BLOB NOT NULL,
    secret_key  BLOB NOT NULL,
    created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS peers (
    device_id   TEXT PRIMARY KEY,
    public_key  BLOB NOT NULL,
    shared_key  BLOB NOT NULL,
    label       TEXT,
    trusted_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
    message_id  TEXT PRIMARY KEY,
    author_id   TEXT NOT NULL,
    body        TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    edited_at   INTEGER,
    deleted     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS events (
    event_id    TEXT PRIMARY KEY,
    author_id   TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    data        BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS pending_deliveries (
    message_id  TEXT NOT NULL,
    peer_id     TEXT NOT NULL,
    state       TEXT NOT NULL,
    updated_at  INTEGER NOT NULL,
    PRIMARY KEY (message_id, peer_id)
);

CREATE TABLE IF NOT EXISTS sync_state (
    peer_id     TEXT PRIMARY KEY,
    last_seq    INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS conversation_metadata (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS deletion_requests (
    message_id  TEXT PRIMARY KEY,
    requester   TEXT NOT NULL,
    state       TEXT NOT NULL,
    expires_at  INTEGER NOT NULL,
    created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS delivery_receipts (
    message_id  TEXT NOT NULL,
    peer_id     TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    PRIMARY KEY (message_id, peer_id)
);

CREATE TABLE IF NOT EXISTS connection_history (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    peer_id     TEXT,
    connected_at INTEGER NOT NULL,
    result      TEXT NOT NULL
);
"#;

pub struct AppDb {
    pub conn: rusqlite::Connection,
}

impl AppDb {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let conn = rusqlite::Connection::open(path)?;
        conn.pragma_update(None, "foreign_keys", "ON").ok();
        conn.execute_batch(SCHEMA)?;
        Ok(Self { conn })
    }

    /// Idempotent insert of an event. Returns true if newly stored.
    pub fn store_event(&self, ev: &StoredEvent) -> rusqlite::Result<bool> {
        let data = bincode::serialize(ev).expect("serialize");
        let changed = self.conn.execute(
            "INSERT OR IGNORE INTO events (event_id, author_id, created_at, data) VALUES (?1,?2,?3,?4)",
            params![ev.event_id, ev.author_id, ev.created_at, data],
        )?;
        Ok(changed > 0)
    }

    pub fn all_event_ids(&self) -> rusqlite::Result<Vec<EventId>> {
        let mut s = self.conn.prepare("SELECT event_id FROM events ORDER BY created_at, event_id")?;
        let rows = s.query_map([], |r| r.get(0))?;
        rows.collect()
    }

    pub fn events_missing(&self, want: &[EventId]) -> rusqlite::Result<Vec<StoredEvent>> {
        if want.is_empty() {
            return Ok(vec![]);
        }
        let mut out = Vec::new();
        for id in want {
            if let Ok(data) = self.conn.query_row(
                "SELECT data FROM events WHERE event_id = ?1",
                params![id],
                |r| r.get::<_, Vec<u8>>(0),
            ) {
                if let Ok(ev) = bincode::deserialize::<StoredEvent>(&data) {
                    out.push(ev);
                }
            }
        }
        Ok(out)
    }

    pub fn load_events(&self) -> rusqlite::Result<Vec<StoredEvent>> {
        let mut s = self.conn.prepare("SELECT data FROM events ORDER BY created_at, event_id")?;
        let rows = s.query_map([], |r| {
            let data: Vec<u8> = r.get(0)?;
            Ok(bincode::deserialize::<StoredEvent>(&data).unwrap())
        })?;
        rows.collect()
    }

    pub fn peers(&self) -> rusqlite::Result<Vec<String>> {
        let mut s = self.conn.prepare("SELECT device_id FROM peers")?;
        let rows = s.query_map([], |r| r.get(0))?;
        rows.collect()
    }

    pub fn upsert_delivery(&self, message_id: &str, peer_id: &str, state: &str, at: i64) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO pending_deliveries (message_id, peer_id, state, updated_at)
             VALUES (?1,?2,?3,?4)
             ON CONFLICT(message_id, peer_id) DO UPDATE SET state=excluded.state, updated_at=excluded.updated_at",
            params![message_id, peer_id, state, at],
        )?;
        Ok(())
    }

    pub fn log_connection(&self, peer_id: Option<&str>, result: &str, at: i64) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO connection_history (peer_id, connected_at, result) VALUES (?1,?2,?3)",
            params![peer_id, at, result],
        )?;
        Ok(())
    }

    /// Wipe all message history (events + pending deliveries). Peer trust and
    /// identity are preserved — only the conversation log is cleared.
    pub fn clear_history(&self) -> rusqlite::Result<()> {
        self.conn.execute_batch(
            "DELETE FROM events; DELETE FROM pending_deliveries;",
        )?;
        Ok(())
    }
}
