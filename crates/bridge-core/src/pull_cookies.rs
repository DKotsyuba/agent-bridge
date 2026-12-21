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

use crate::storage::{Storage, bump_counter, count, from_sql, to_sql};
use crate::types::CoreError;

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
    pub fn pull_cookies(
        &self,
        address: &str,
        actor: &str,
    ) -> Result<Vec<StoredPullCookie>, CoreError> {
        let mut statement = self.connection.prepare(
            "SELECT producer, cookie, endpoint_epoch, generation, version
             FROM pull_cookies WHERE address = ?1 AND actor = ?2",
        )?;
        let rows = statement.query_map(params![address, actor], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
            ))
        })?;
        rows.map(|row| {
            let (producer, cookie, epoch, generation, version) = row?;
            Ok(StoredPullCookie {
                producer,
                cookie,
                epoch: from_sql(epoch)?,
                generation: from_sql(generation)?,
                version: from_sql(version)?,
            })
        })
        .collect()
    }

    /// Applies `writes` to one address in one immediate transaction, each by
    /// compare-and-set, and returns how many conflicted.
    ///
    /// A write with `read = None` only inserts, and one with `Some(v)` only
    /// updates the row still at version `v`, so it never recreates an evicted
    /// row. A conflict leaves that row alone and the others still commit.
    /// Beyond the per-address and overall bounds the lowest versions are
    /// evicted, never a row written by this call.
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
                     ON CONFLICT (address, actor, producer) DO NOTHING",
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
            evict(&tx, Some(address), MAX_PULL_COOKIES_PER_ADDRESS, &written)?;
            evict(&tx, None, MAX_PULL_COOKIE_ROWS, &written)?;
        }
        tx.commit()?;
        Ok(conflicts)
    }
}

/// Deletes the lowest versions of `address` (or of every address) beyond
/// `bound`, keeping every version in `keep`.
fn evict(
    connection: &rusqlite::Connection,
    address: Option<&str>,
    bound: usize,
    keep: &[i64],
) -> Result<(), CoreError> {
    let rows = count(
        connection,
        "SELECT COUNT(*) FROM pull_cookies WHERE ?1 IS NULL OR address = ?1",
        params![address],
    )?;
    let mut excess = rows.saturating_sub(bound as u64);
    if excess == 0 {
        return Ok(());
    }
    let oldest: Vec<i64> = connection
        .prepare(
            "SELECT version FROM pull_cookies WHERE ?1 IS NULL OR address = ?1
             ORDER BY version LIMIT ?2",
        )?
        .query_map(
            params![address, to_sql(excess + keep.len() as u64)?],
            |row| row.get(0),
        )?
        .collect::<Result<_, _>>()?;
    for version in oldest.into_iter().filter(|version| !keep.contains(version)) {
        if excess == 0 {
            break;
        }
        connection.execute("DELETE FROM pull_cookies WHERE version = ?1", [version])?;
        excess -= 1;
    }
    Ok(())
}
