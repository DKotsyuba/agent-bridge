//! Restart-safe Pull producer cookies and the daemon run counter.
//!
//! The one `pull_cookies` table is the only cookie store. Every write is a
//! compare-and-set on the version its planner read, so a late writer never
//! overwrites a newer value. Clearing a cookie keeps a versioned row with no
//! cookie (a tombstone), so an older writer that read "nothing stored" still
//! conflicts. Cookie values appear only in the cookie column, never in `Debug`
//! output or errors.

use std::fmt;

use rusqlite::params;

use crate::storage::{Storage, bump_counter, count, to_sql};
use crate::types::{CoreError, NativeAddress};

/// Most cookie rows, tombstones included, kept for one address.
pub const MAX_PULL_COOKIES_PER_ADDRESS: usize = 64;

/// Most cookie rows, tombstones included, kept for all addresses.
pub const MAX_PULL_COOKIE_ROWS: usize = 4096;

/// Run numbers below this bound keep `(run << 32) | tick` within a signed
/// 64-bit integer.
const PULL_RUN_BOUND: u64 = 1 << 31;

/// One stored row of an address and actor; `cookie` is `None` for a tombstone.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredPullCookie {
    /// Producer name.
    pub producer: String,
    /// Stored cookie text, or `None` after a clear.
    pub cookie: Option<String>,
    /// Binding epoch of the plan that stored it.
    pub epoch: u64,
    /// Context generation of the plan that stored it.
    pub generation: u64,
    /// Compare-and-set version.
    pub version: u64,
}

impl fmt::Debug for StoredPullCookie {
    /// Redacts the cookie value.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredPullCookie")
            .field("producer", &self.producer)
            .field("cookie", &self.cookie.as_ref().map(|_| "<redacted>"))
            .field("epoch", &self.epoch)
            .field("generation", &self.generation)
            .field("version", &self.version)
            .finish()
    }
}

/// One cookie write of one address.
#[derive(Clone, PartialEq, Eq)]
pub struct PullCookieWrite {
    /// Native actor id.
    pub actor: String,
    /// Producer name.
    pub producer: String,
    /// Version read at planning; `None` when no row was stored.
    pub read: Option<u64>,
    /// New cookie, or `None` to clear it.
    pub cookie: Option<String>,
    /// Binding epoch at planning.
    pub epoch: u64,
    /// Context generation at planning.
    pub generation: u64,
    /// Version of the new row; unique across all writes.
    pub version: u64,
}

impl fmt::Debug for PullCookieWrite {
    /// Redacts the cookie value.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PullCookieWrite")
            .field("actor", &self.actor)
            .field("producer", &self.producer)
            .field("read", &self.read)
            .field("cookie", &self.cookie.as_ref().map(|_| "<redacted>"))
            .field("epoch", &self.epoch)
            .field("generation", &self.generation)
            .field("version", &self.version)
            .finish()
    }
}

impl Storage {
    /// Durably opens a new Pull run and returns its number.
    ///
    /// Runs are strictly increasing across reopen. A run of 2^31 or more is
    /// refused with [`CoreError::Capacity`] and changes nothing.
    pub fn begin_pull_run(&mut self) -> Result<u64, CoreError> {
        let tx = self.begin()?;
        let run = bump_counter(&tx, "pull_run")?;
        if run >= PULL_RUN_BOUND {
            return Err(CoreError::Capacity {
                limit: "counter pull_run is exhausted".into(),
            });
        }
        tx.commit()?;
        Ok(run)
    }

    /// The rows of one address and actor, tombstones included, from one
    /// statement without a transaction.
    ///
    /// A row whose epoch, generation or version is not a non-negative integer
    /// is left out, so only its producer is affected; that producer's next
    /// write that read nothing replaces it. A cookie that is not text reads as
    /// none and keeps its version.
    pub fn pull_cookies(
        &self,
        address: &str,
        actor: &str,
    ) -> Result<Vec<StoredPullCookie>, CoreError> {
        let mut statement = self.connection.prepare(
            "SELECT producer, cookie, endpoint_epoch, generation, version
             FROM pull_cookies WHERE address = ?1 AND actor = ?2",
        )?;
        let mut rows = statement.query(params![address, actor])?;
        let mut stored = Vec::new();
        while let Some(row) = rows.next()? {
            let number = |index| {
                row.get::<_, i64>(index)
                    .ok()
                    .and_then(|value| u64::try_from(value).ok())
            };
            let (Ok(producer), Some(epoch), Some(generation), Some(version)) =
                (row.get::<_, String>(0), number(2), number(3), number(4))
            else {
                continue;
            };
            stored.push(StoredPullCookie {
                producer,
                cookie: row.get::<_, Option<String>>(1).unwrap_or_default(),
                epoch,
                generation,
                version,
            });
        }
        Ok(stored)
    }

    /// Applies `writes` to one address in one immediate transaction, each by
    /// compare-and-set, and returns how many conflicted.
    ///
    /// A write with `read = None` only inserts (or replaces a row that
    /// [`Storage::pull_cookies`] leaves out as undecodable), and one with
    /// `Some(v)` only updates the row still at version `v`, so it never
    /// recreates an evicted row. A conflict leaves that row alone and the
    /// others still commit. Beyond the per-address bound the lowest versions of
    /// child actors are evicted before any of the address's root actor; beyond
    /// the overall bound the lowest versions are. A row written by this call is
    /// never evicted.
    pub fn commit_pull_cookies(
        &mut self,
        address: &str,
        writes: &[PullCookieWrite],
    ) -> Result<usize, CoreError> {
        let tx = self.begin()?;
        let mut conflicts = 0;
        let mut written = Vec::with_capacity(writes.len());
        for write in writes {
            let epoch = to_sql(write.epoch)?;
            let generation = to_sql(write.generation)?;
            let version = to_sql(write.version)?;
            let changed = match write.read {
                None => tx.execute(
                    "INSERT INTO pull_cookies
                         (address, actor, producer, cookie, endpoint_epoch, generation, version)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT (address, actor, producer) DO UPDATE SET
                         cookie = excluded.cookie, endpoint_epoch = excluded.endpoint_epoch,
                         generation = excluded.generation, version = excluded.version
                     WHERE NOT (typeof(endpoint_epoch) = 'integer' AND endpoint_epoch >= 0
                         AND typeof(generation) = 'integer' AND generation >= 0
                         AND typeof(version) = 'integer' AND version >= 0)",
                    params![
                        address,
                        write.actor,
                        write.producer,
                        write.cookie,
                        epoch,
                        generation,
                        version
                    ],
                )?,
                Some(read) => tx.execute(
                    "UPDATE pull_cookies
                     SET cookie = ?4, endpoint_epoch = ?5, generation = ?6, version = ?7
                     WHERE address = ?1 AND actor = ?2 AND producer = ?3 AND version = ?8",
                    params![
                        address,
                        write.actor,
                        write.producer,
                        write.cookie,
                        epoch,
                        generation,
                        version,
                        to_sql(read)?
                    ],
                )?,
            };
            if changed == 0 {
                conflicts += 1;
            } else {
                written.push(version);
            }
        }
        if !written.is_empty() {
            // The root actor of an address is its own native session.
            let root = NativeAddress::parse(address)
                .ok()
                .map(|parsed| parsed.native_session_id);
            evict(
                &tx,
                Some(address),
                root.as_deref(),
                MAX_PULL_COOKIES_PER_ADDRESS,
                &written,
            )?;
            evict(&tx, None, None, MAX_PULL_COOKIE_ROWS, &written)?;
        }
        tx.commit()?;
        Ok(conflicts)
    }
}

/// Deletes rows of `address` (or of every address) beyond `bound`: those of
/// actors other than `root` first, then the lowest versions, keeping every
/// version in `keep`.
fn evict(
    connection: &rusqlite::Connection,
    address: Option<&str>,
    root: Option<&str>,
    bound: usize,
    keep: &[i64],
) -> Result<(), CoreError> {
    let rows = count(
        connection,
        "SELECT COUNT(*) FROM pull_cookies WHERE ?1 IS NULL OR address = ?1",
        params![address],
    )?;
    let excess = rows.saturating_sub(bound as u64);
    if excess == 0 {
        return Ok(());
    }
    let keep = keep
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(",");
    connection.execute(
        "DELETE FROM pull_cookies WHERE rowid IN (
             SELECT rowid FROM pull_cookies
             WHERE (?1 IS NULL OR address = ?1)
               AND version NOT IN (SELECT value FROM json_each(?3))
             ORDER BY actor IS ?2, version LIMIT ?4)",
        params![address, root, format!("[{keep}]"), to_sql(excess)?],
    )?;
    Ok(())
}
