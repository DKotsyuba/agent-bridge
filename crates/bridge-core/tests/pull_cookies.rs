//! Restart-safe Pull cookie storage: compare-and-set, tombstones, bounds, the
//! run counter and the additive schema.

use crate::common::TempDir;
use bridge_core::pull_cookies::{
    MAX_PULL_COOKIE_ROWS, MAX_PULL_COOKIES_PER_ADDRESS, PullCookieWrite, StoredPullCookie,
};
use bridge_core::{Limits, Storage};
use rusqlite::Connection;

/// The address most cases write.
const ADDRESS: &str = "local/claude-code/store-a/session-1";

/// Ordinary admission limits.
fn limits() -> Limits {
    Limits::new(64)
}

/// One write of `producer` at `version`, read as `read`.
fn write(producer: &str, read: Option<u64>, cookie: Option<&str>, version: u64) -> PullCookieWrite {
    PullCookieWrite {
        actor: "session-1".into(),
        producer: producer.into(),
        read,
        cookie: cookie.map(str::to_owned),
        epoch: 3,
        generation: 7,
        version,
    }
}

/// The stored rows of [`ADDRESS`]' root actor, ordered by producer.
fn rows(storage: &Storage, address: &str) -> Vec<StoredPullCookie> {
    let mut rows = storage.pull_cookies(address, "session-1").unwrap();
    rows.sort_by(|a, b| a.producer.cmp(&b.producer));
    rows
}

/// A fresh in-memory store.
fn memory() -> Storage {
    Storage::open_in_memory(limits()).unwrap()
}

#[test]
fn a_cookie_round_trips_across_reopen_at_its_byte_bound() {
    let dir = TempDir::new("pull-cookie-reopen");
    let path = dir.path("bridge.db");
    let longest = "é".repeat(1024);
    {
        let mut storage = Storage::open(&path, limits()).unwrap();
        let conflicts = storage
            .commit_pull_cookies(ADDRESS, &[write("memory", None, Some(&longest), 1)])
            .unwrap();
        assert_eq!(conflicts, 0);
        let over = format!("{longest}x");
        assert!(
            storage
                .commit_pull_cookies(ADDRESS, &[write("quota", None, Some(&over), 2)])
                .is_err()
        );
    }
    let storage = Storage::open(&path, limits()).unwrap();
    let stored = rows(&storage, ADDRESS);
    assert_eq!(
        stored,
        [StoredPullCookie {
            producer: "memory".into(),
            cookie: Some(longest),
            epoch: 3,
            generation: 7,
            version: 1,
        }]
    );
    assert!(!format!("{stored:?}").contains('é'));
}

#[test]
fn runs_increase_across_reopen_and_row_removal() {
    let dir = TempDir::new("pull-run");
    let path = dir.path("bridge.db");
    let run = |path: &std::path::Path| {
        Storage::open(path, limits())
            .unwrap()
            .begin_pull_run()
            .unwrap()
    };
    let first = run(&path);
    let second = run(&path);
    assert!(second > first);
    Connection::open(&path)
        .unwrap()
        .execute("DELETE FROM pull_cookies", [])
        .unwrap();
    assert!(run(&path) > second);
    Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE counters SET value = ?1 WHERE name = 'pull_run'",
            [(1_i64 << 31) - 1],
        )
        .unwrap();
    let mut storage = Storage::open(&path, limits()).unwrap();
    assert!(storage.begin_pull_run().is_err());
    let value: i64 = Connection::open(&path)
        .unwrap()
        .query_row(
            "SELECT value FROM counters WHERE name = 'pull_run'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(value, (1_i64 << 31) - 1);
}

#[test]
fn a_second_writer_of_the_same_read_conflicts() {
    let mut storage = memory();
    let commit = |storage: &mut Storage, one: PullCookieWrite| {
        storage.commit_pull_cookies(ADDRESS, &[one]).unwrap()
    };
    assert_eq!(commit(&mut storage, write("memory", None, Some("a"), 1)), 0);
    assert_eq!(commit(&mut storage, write("memory", None, Some("b"), 2)), 1);
    assert_eq!(
        commit(&mut storage, write("memory", Some(1), Some("c"), 3)),
        0
    );
    assert_eq!(
        commit(&mut storage, write("memory", Some(1), Some("d"), 4)),
        1
    );
    assert_eq!(rows(&storage, ADDRESS)[0].cookie.as_deref(), Some("c"));
}

#[test]
fn a_clear_keeps_a_tombstone_that_refuses_an_older_reader() {
    let mut storage = memory();
    let commit = |storage: &mut Storage, one: PullCookieWrite| {
        storage.commit_pull_cookies(ADDRESS, &[one]).unwrap()
    };
    // A read nothing; B writes; C reads B's row and clears it; A commits.
    assert_eq!(commit(&mut storage, write("memory", None, Some("b"), 2)), 0);
    assert_eq!(commit(&mut storage, write("memory", Some(2), None, 3)), 0);
    assert_eq!(commit(&mut storage, write("memory", None, Some("a"), 4)), 1);
    let stored = rows(&storage, ADDRESS);
    assert_eq!((stored[0].cookie.as_deref(), stored[0].version), (None, 3));
}

#[test]
fn a_stale_update_of_an_evicted_row_recreates_nothing() {
    let mut storage = memory();
    storage
        .commit_pull_cookies(ADDRESS, &[write("memory", None, Some("a"), 1)])
        .unwrap();
    for index in 0..MAX_PULL_COOKIES_PER_ADDRESS {
        let producer = format!("producer-{index}");
        storage
            .commit_pull_cookies(
                ADDRESS,
                &[write(&producer, None, Some("x"), 10 + index as u64)],
            )
            .unwrap();
    }
    let conflicts = storage
        .commit_pull_cookies(ADDRESS, &[write("memory", Some(1), Some("b"), 1000)])
        .unwrap();
    assert_eq!(conflicts, 1);
    assert!(
        rows(&storage, ADDRESS)
            .iter()
            .all(|row| row.producer != "memory")
    );
}

#[test]
fn one_conflicting_row_does_not_block_its_batch() {
    let mut storage = memory();
    storage
        .commit_pull_cookies(ADDRESS, &[write("quota", None, Some("a"), 1)])
        .unwrap();
    let conflicts = storage
        .commit_pull_cookies(
            ADDRESS,
            &[
                write("memory", None, Some("m"), 2),
                write("quota", None, Some("b"), 3),
                write("run", None, Some("r"), 4),
            ],
        )
        .unwrap();
    assert_eq!(conflicts, 1);
    let cookies: Vec<_> = rows(&storage, ADDRESS)
        .into_iter()
        .map(|row| row.cookie.unwrap())
        .collect();
    assert_eq!(cookies, ["m", "a", "r"]);
}

#[test]
fn bounds_evict_the_lowest_version_and_never_the_written_row() {
    let mut storage = memory();
    let address = |index: usize| format!("local/claude-code/store-a/session-{index}");
    let addresses = MAX_PULL_COOKIE_ROWS / MAX_PULL_COOKIES_PER_ADDRESS;
    for index in 0..addresses {
        let batch: Vec<_> = (0..MAX_PULL_COOKIES_PER_ADDRESS)
            .map(|producer| {
                let version = 100 + (index * MAX_PULL_COOKIES_PER_ADDRESS + producer) as u64;
                write(&format!("p{producer:02}"), None, Some("x"), version)
            })
            .collect();
        storage
            .commit_pull_cookies(&address(index), &batch)
            .unwrap();
    }
    let has = |storage: &Storage, index: usize, producer: &str| {
        rows(storage, &address(index))
            .iter()
            .any(|row| row.producer == producer)
    };
    // The 65th row of the last address carries the lowest version of all.
    let last = addresses - 1;
    storage
        .commit_pull_cookies(&address(last), &[write("late", None, Some("y"), 1)])
        .unwrap();
    assert_eq!(
        rows(&storage, &address(last)).len(),
        MAX_PULL_COOKIES_PER_ADDRESS
    );
    assert!(has(&storage, last, "late"));
    assert!(!has(&storage, last, "p00"));
    assert!(has(&storage, 0, "p00"));
    // The 4097th row overall evicts the lowest version, not itself.
    storage
        .commit_pull_cookies(&address(addresses), &[write("new", None, Some("z"), 2)])
        .unwrap();
    assert!(has(&storage, addresses, "new"));
    assert!(!has(&storage, last, "late"), "version 1 is now the lowest");
    let total: usize = (0..=addresses)
        .map(|index| rows(&storage, &address(index)).len())
        .sum();
    assert_eq!(total, MAX_PULL_COOKIE_ROWS);
}

#[test]
fn a_version_eleven_file_gains_the_table_and_keeps_its_version() {
    let dir = TempDir::new("pull-cookie-v11");
    let path = dir.path("bridge.db");
    drop(Storage::open(&path, limits()).unwrap());
    let raw = Connection::open(&path).unwrap();
    raw.execute_batch("DROP TABLE pull_cookies; DELETE FROM counters WHERE name = 'pull_run';")
        .unwrap();
    drop(raw);
    let mut storage = Storage::open(&path, limits()).unwrap();
    assert_eq!(storage.begin_pull_run().unwrap(), 1);
    assert_eq!(rows(&storage, ADDRESS), []);
    let version: String = Connection::open(&path)
        .unwrap()
        .query_row(
            "SELECT value FROM schema_meta WHERE key = 'schema_version'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(version, "11");
}

#[test]
fn an_undecodable_row_affects_only_its_producer_and_is_replaced_by_its_next_write() {
    let dir = TempDir::new("pull-cookie-bad-row");
    let path = dir.path("bridge.db");
    let mut storage = Storage::open(&path, limits()).unwrap();
    let producers = ["epoch", "generation", "good", "version"];
    let batch: Vec<_> = producers
        .iter()
        .zip(1..)
        .map(|(producer, version)| write(producer, None, Some("old"), version))
        .collect();
    storage.commit_pull_cookies(ADDRESS, &batch).unwrap();
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "UPDATE pull_cookies SET endpoint_epoch = -1 WHERE producer = 'epoch';
             UPDATE pull_cookies SET generation = 'x' WHERE producer = 'generation';
             UPDATE pull_cookies SET version = -7 WHERE producer = 'version';",
        )
        .unwrap();
    let readable = |storage: &Storage| -> Vec<String> {
        rows(storage, ADDRESS)
            .into_iter()
            .map(|row| row.producer)
            .collect()
    };
    assert_eq!(readable(&storage), ["good"]);
    for (producer, version) in [("epoch", 10), ("generation", 11), ("version", 12)] {
        let first = write(producer, None, Some("new"), version);
        let stale = write(producer, None, Some("stale"), version + 10);
        assert_eq!(storage.commit_pull_cookies(ADDRESS, &[first]).unwrap(), 0);
        assert_eq!(storage.commit_pull_cookies(ADDRESS, &[stale]).unwrap(), 1);
    }
    assert_eq!(readable(&storage), producers);
    let cookies: Vec<_> = rows(&storage, ADDRESS)
        .into_iter()
        .map(|row| row.cookie.unwrap())
        .collect();
    assert_eq!(cookies, ["new", "new", "old", "new"]);
}

#[test]
fn child_cookies_never_evict_the_roots_cookie() {
    let mut storage = memory();
    storage
        .commit_pull_cookies(ADDRESS, &[write("memory", None, Some("root"), 1)])
        .unwrap();
    for index in 0..MAX_PULL_COOKIES_PER_ADDRESS + 6 {
        let mut child = write("memory", None, Some("child"), 10 + index as u64);
        child.actor = format!("agent-{index}");
        storage.commit_pull_cookies(ADDRESS, &[child]).unwrap();
    }
    assert_eq!(rows(&storage, ADDRESS)[0].cookie.as_deref(), Some("root"));
    let children = (0..MAX_PULL_COOKIES_PER_ADDRESS + 6)
        .filter(|index| {
            !storage
                .pull_cookies(ADDRESS, &format!("agent-{index}"))
                .unwrap()
                .is_empty()
        })
        .collect::<Vec<_>>();
    // The root takes one place; the newest children keep the others.
    assert_eq!(children.len(), MAX_PULL_COOKIES_PER_ADDRESS - 1);
    assert_eq!(children[0], 7);
}
