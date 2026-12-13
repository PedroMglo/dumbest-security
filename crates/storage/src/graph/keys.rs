//! A local SQLCipher key lives in a separate private directory. No key on the
//! command line, in environment variables, in logs or in catalog metadata.
use crate::StorageError::{self, Unavailable};
use ds_isolation::OfflineGuard;
use rusqlite::Connection;
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
use zeroize::Zeroizing;
const NAME: &str = "catalog.key";

pub fn init_key(guard: &OfflineGuard, dir: &Path) -> Result<(), StorageError> {
    guard.private_directory(dir).map_err(|_| Unavailable)?;
    if fs::read_dir(dir).map_err(|_| Unavailable)?.next().is_some() {
        return Err(Unavailable);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    getrandom::fill(key.as_mut()).map_err(|_| Unavailable)?;
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(dir.join(NAME))
        .map_err(|_| Unavailable)?;
    guard
        .private_file(&dir.join(NAME))
        .map_err(|_| Unavailable)?;
    file.write_all(&key[..])
        .and_then(|_| file.sync_all())
        .map_err(|_| Unavailable)?;
    fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| Unavailable)
}

pub(super) fn read_key(
    guard: &OfflineGuard,
    dir: &Path,
) -> Result<Zeroizing<[u8; 32]>, StorageError> {
    let mut input = guard.private_input(dir, NAME).map_err(|_| Unavailable)?;
    let mut key = Zeroizing::new([0u8; 32]);
    input.read_exact(&mut key[..]).map_err(|_| Unavailable)?;
    if input.read(&mut [0u8; 1]).map_err(|_| Unavailable)? != 0 || *key == [0; 32] {
        return Err(Unavailable);
    }
    Ok(key)
}

pub(super) fn unlock(db: &Connection, key: &[u8; 32]) -> Result<(), StorageError> {
    use std::fmt::Write as _;
    // SQLCipher raw key syntax. Only hex-encoded random bytes enter this
    // statement. Never include SQL diagnostics or tracing in this boundary.
    let mut sql = Zeroizing::new(String::with_capacity(96));
    sql.push_str("PRAGMA key = \"x'");
    for b in key {
        write!(&mut *sql, "{b:02x}").map_err(|_| Unavailable)?;
    }
    sql.push_str("'\";");
    db.execute_batch(&sql).map_err(|_| Unavailable)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA cipher_log_level=NONE; PRAGMA cipher_memory_security=ON;")
        .map_err(|_| Unavailable)?;
    let version: String = db
        .pragma_query_value(None, "cipher_version", |r| r.get(0))
        .map_err(|_| Unavailable)?;
    if !version.starts_with("4.") {
        return Err(Unavailable);
    }
    // Force page authentication. A missing, incorrect or legacy key must
    // never fall back to plaintext or silently initialize an existing file.
    db.query_row("SELECT count(*) FROM sqlite_schema", [], |r| {
        r.get::<_, i64>(0)
    })
    .map_err(|_| Unavailable)?;
    Ok(())
}
