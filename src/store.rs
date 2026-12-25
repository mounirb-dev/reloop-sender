//! Everything kept between runs: keys, domains and the queue, in SQLite.

use crate::now;
use rsa::sha2::{Digest, Sha256};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use std::{path::Path, sync::Mutex};

/// A claim older than this belongs to a process that died while sending.
const CLAIM_SECS: i64 = 20 * 60;
const KEEP_SECS: i64 = 30 * 24 * 60 * 60;

pub struct Store(Mutex<Connection>);

pub struct Domain {
    pub name: String,
    pub selector: String,
    pub pem: String,
}

/// One recipient of one message, taken for delivery.
pub struct Job {
    pub id: i64,
    pub message: String,
    pub sender: String,
    pub to: String,
    pub attempts: u32,
    pub created: i64,
}

#[derive(Serialize)]
pub struct Status {
    pub id: String,
    pub from: String,
    pub created_at: i64,
    pub recipients: Vec<RecipientStatus>,
}

#[derive(Serialize)]
pub struct RecipientStatus {
    pub to: String,
    pub status: String,
    pub attempts: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

pub fn random(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    getrandom::fill(&mut buffer).expect("the system has no randomness");
    buffer.iter().map(|b| format!("{b:02x}")).collect()
}

fn hash(secret: &str) -> String {
    Sha256::digest(secret.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

type Result<T> = std::result::Result<T, rusqlite::Error>;

impl Store {
    pub fn open(dir: &Path) -> Result<Self> {
        let db = Connection::open(dir.join("sender.db"))?;
        db.busy_timeout(std::time::Duration::from_secs(10))?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA cache_size = -512;
             CREATE TABLE IF NOT EXISTS keys (name TEXT PRIMARY KEY, hash TEXT NOT NULL UNIQUE);
             CREATE TABLE IF NOT EXISTS domains (
               name TEXT PRIMARY KEY, selector TEXT NOT NULL, pem TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS messages (
               id TEXT PRIMARY KEY, key TEXT NOT NULL, idempotency TEXT, sender TEXT NOT NULL,
               created INTEGER NOT NULL, raw BLOB, UNIQUE (key, idempotency));
             CREATE TABLE IF NOT EXISTS recipients (
               id INTEGER PRIMARY KEY, message TEXT NOT NULL REFERENCES messages (id),
               address TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'queued',
               attempts INTEGER NOT NULL DEFAULT 0, next INTEGER NOT NULL, detail TEXT);
             CREATE INDEX IF NOT EXISTS due ON recipients (next) WHERE status IN ('queued', 'sending');
             CREATE INDEX IF NOT EXISTS of_message ON recipients (message);",
        )?;
        Ok(Self(Mutex::new(db)))
    }

    fn db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Returns the secret, which is not stored and cannot be shown again.
    pub fn add_key(&self, name: &str) -> Result<String> {
        let secret = format!("rs_{}", random(24));
        self.db().execute("INSERT INTO keys VALUES (?, ?)", params![name, hash(&secret)])?;
        Ok(secret)
    }

    pub fn remove_key(&self, name: &str) -> Result<bool> {
        Ok(self.db().execute("DELETE FROM keys WHERE name = ?", [name])? > 0)
    }

    pub fn key_name(&self, secret: &str) -> Result<Option<String>> {
        self.db()
            .query_row("SELECT name FROM keys WHERE hash = ?", [hash(secret)], |r| r.get(0))
            .optional()
    }

    pub fn add_domain(&self, domain: &Domain) -> Result<()> {
        self.db().execute(
            "INSERT OR IGNORE INTO domains VALUES (?, ?, ?)",
            params![domain.name, domain.selector, domain.pem],
        )?;
        Ok(())
    }

    pub fn remove_domain(&self, name: &str) -> Result<bool> {
        Ok(self.db().execute("DELETE FROM domains WHERE name = ?", [name])? > 0)
    }

    pub fn domains(&self) -> Result<Vec<Domain>> {
        let db = self.db();
        let mut query = db.prepare("SELECT name, selector, pem FROM domains ORDER BY name")?;
        let rows = query.query_map([], |r| {
            Ok(Domain { name: r.get(0)?, selector: r.get(1)?, pem: r.get(2)? })
        })?;
        rows.collect()
    }

    /// The domain that covers `name`: itself, or one it is a subdomain of.
    pub fn domain_for(&self, name: &str) -> Result<Option<Domain>> {
        let name = name.to_ascii_lowercase();
        Ok(self
            .domains()?
            .into_iter()
            .filter(|d| {
                name.strip_suffix(&d.name).is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
            })
            .max_by_key(|d| d.name.len()))
    }

    /// Queues a message. The same idempotency key returns the first one's id.
    pub fn enqueue(
        &self,
        key: &str,
        idempotency: Option<&str>,
        sender: &str,
        to: &[String],
        raw: &[u8],
    ) -> Result<String> {
        let mut db = self.db();
        let tx = db.transaction()?;
        if let Some(known) = tx
            .query_row(
                "SELECT id FROM messages WHERE key = ? AND idempotency = ?",
                params![key, idempotency],
                |r| r.get(0),
            )
            .optional()?
        {
            return Ok(known);
        }
        let id = random(12);
        tx.execute(
            "INSERT INTO messages VALUES (?, ?, ?, ?, ?, ?)",
            params![id, key, idempotency, sender, now(), raw],
        )?;
        for address in to {
            tx.execute(
                "INSERT INTO recipients (message, address, next) VALUES (?, ?, ?)",
                params![id, address, now()],
            )?;
        }
        tx.commit()?;
        Ok(id)
    }

    /// Takes one recipient that is due and whose domain is not in `busy`. The
    /// update is atomic, so two processes never send the same one.
    pub fn claim(&self, busy: &[String]) -> Result<Option<Job>> {
        let mut db = self.db();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let job = {
            let mut query = tx.prepare(
                "SELECT r.id, r.message, m.sender, r.address, r.attempts, m.created
                 FROM recipients r JOIN messages m ON m.id = r.message
                 WHERE r.status IN ('queued', 'sending') AND r.next <= ? ORDER BY r.next LIMIT 200",
            )?;
            let mut rows = query.query([now()])?;
            let mut found = None;
            while let Some(r) = rows.next()? {
                let to: String = r.get(3)?;
                if busy.iter().any(|b| to.ends_with(&format!("@{b}"))) {
                    continue;
                }
                found = Some(Job {
                    id: r.get(0)?,
                    message: r.get(1)?,
                    sender: r.get(2)?,
                    to,
                    attempts: r.get(4)?,
                    created: r.get(5)?,
                });
                break;
            }
            found
        };
        if let Some(job) = &job {
            tx.execute(
                "UPDATE recipients SET status = 'sending', next = ? WHERE id = ?",
                params![now() + CLAIM_SECS, job.id],
            )?;
        }
        tx.commit()?;
        Ok(job)
    }

    pub fn raw(&self, message: &str) -> Result<Option<Vec<u8>>> {
        self.db().query_row("SELECT raw FROM messages WHERE id = ?", [message], |r| r.get(0))
    }

    pub fn finish(&self, job: &Job, status: &str, detail: &str, next: i64) -> Result<()> {
        let db = self.db();
        db.execute(
            "UPDATE recipients SET status = ?, detail = ?, next = ?, attempts = attempts + 1 WHERE id = ?",
            params![status, detail, next, job.id],
        )?;
        // The content is dropped as soon as nobody is waiting for it.
        db.execute(
            "UPDATE messages SET raw = NULL WHERE id = ?1 AND NOT EXISTS (
               SELECT 1 FROM recipients WHERE message = ?1 AND status IN ('queued', 'sending'))",
            [&job.message],
        )?;
        Ok(())
    }

    /// When the next recipient is due, if there is one.
    pub fn next_due(&self) -> Result<Option<i64>> {
        self.db().query_row(
            "SELECT min(next) FROM recipients WHERE status IN ('queued', 'sending')",
            [],
            |r| r.get(0),
        )
    }

    /// Whether something is being sent, or should be.
    pub fn working(&self) -> Result<bool> {
        self.db().query_row(
            "SELECT EXISTS (SELECT 1 FROM recipients
               WHERE status = 'sending' OR status = 'queued' AND next <= ?)",
            [now()],
            |r| r.get(0),
        )
    }

    pub fn status(&self, key: &str, id: &str) -> Result<Option<Status>> {
        let db = self.db();
        let Some((from, created_at)) = db
            .query_row(
                "SELECT sender, created FROM messages WHERE id = ? AND key = ?",
                params![id, key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
        else {
            return Ok(None);
        };
        let mut query = db.prepare(
            "SELECT address, status, attempts, detail FROM recipients WHERE message = ? ORDER BY id",
        )?;
        let recipients = query
            .query_map([id], |r| {
                Ok(RecipientStatus {
                    to: r.get(0)?,
                    status: r.get(1)?,
                    attempts: r.get(2)?,
                    detail: r.get(3)?,
                })
            })?
            .collect::<Result<_>>()?;
        Ok(Some(Status { id: id.to_owned(), from, created_at, recipients }))
    }

    /// Forgets messages that ended a month ago.
    pub fn clean(&self) -> Result<()> {
        let db = self.db();
        let old = now() - KEEP_SECS;
        db.execute(
            "DELETE FROM recipients WHERE message IN (SELECT id FROM messages WHERE created < ? AND raw IS NULL)",
            [old],
        )?;
        db.execute("DELETE FROM messages WHERE created < ? AND raw IS NULL", [old])?;
        Ok(())
    }
}
