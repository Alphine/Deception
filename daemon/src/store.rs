//! SQLite: keadaan sesi dan riwayat kejadian. Ditulis per kelompok (R15).

use crate::core::Event;
use rusqlite::{params, Connection, Result};

const KEEP_SECS: u64 = 30 * 86400;
const KEEP_ROWS: i64 = 100_000;

pub struct Store(Connection);

impl Store {
    pub fn open(path: &str) -> Result<Self> {
        let db = Connection::open(path)?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, data TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts INTEGER, session TEXT, kind TEXT, data TEXT NOT NULL);",
        )?;
        Ok(Self(db))
    }

    pub fn load(&self) -> Result<Vec<(String, String)>> {
        let mut q = self.0.prepare("SELECT id, data FROM sessions")?;
        let rows = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect()
    }

    pub fn write(&mut self, events: &[Event], sessions: Option<&[(String, String)]>, now: u64) -> Result<()> {
        let tx = self.0.transaction()?;
        for e in events {
            tx.execute(
                "INSERT INTO events(ts, session, kind, data) VALUES (?1, ?2, ?3, ?4)",
                params![e.ts, e.session, e.kind, serde_json::to_string(e).unwrap_or_default()],
            )?;
        }
        if let Some(all) = sessions {
            tx.execute("DELETE FROM sessions", [])?;
            for (id, data) in all {
                tx.execute("INSERT INTO sessions(id, data) VALUES (?1, ?2)", params![id, data])?;
            }
        }
        if !events.is_empty() {
            tx.execute("DELETE FROM events WHERE ts < ?1", params![now.saturating_sub(KEEP_SECS)])?;
            tx.execute("DELETE FROM events WHERE id <= (SELECT MAX(id) FROM events) - ?1", params![KEEP_ROWS])?;
        }
        tx.commit()
    }
}
