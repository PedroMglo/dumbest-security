use super::{
    SqliteGraphCatalog, StorageError, Unavailable, CATALOG_COPY_FILE_NAME, CATALOG_FILE_NAME,
    COPY_JOURNAL_FILE_NAME,
};
use ds_isolation::OfflineGuard;
use std::{
    fs,
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

const JOURNAL_FILE_NAME: &str = "catalog.sqlite-journal";

fn same_version(first: &fs::Metadata, last: &fs::Metadata) -> bool {
    first.dev() == last.dev()
        && first.ino() == last.ino()
        && first.len() == last.len()
        && first.mtime() == last.mtime()
        && first.mtime_nsec() == last.mtime_nsec()
        && first.ctime() == last.ctime()
        && first.ctime_nsec() == last.ctime_nsec()
}

impl SqliteGraphCatalog {
    /// Recover a quiesced local catalog into a separate private, empty directory.
    /// Open the source pair as files only. SQLCipher operates on the copies.
    pub fn recover_copy_from(
        guard: &OfflineGuard,
        source: &Path,
        keys: &Path,
        domain: &str,
        destination: &Path,
    ) -> Result<(), StorageError> {
        if source.starts_with(keys) || keys.starts_with(source) {
            return Err(Unavailable);
        }
        guard
            .restrict_catalog_copy((source, keys), (destination, keys))
            .map_err(|_| Unavailable)?;
        stage_recovery_pair(guard, source, destination).map_err(|_| Unavailable)?;
        Self::recover_staged_copy(guard, destination, keys, domain)
    }
}

fn stage_recovery_pair(guard: &OfflineGuard, source: &Path, destination: &Path) -> io::Result<()> {
    let refused = || io::Error::from(io::ErrorKind::InvalidData);
    if fs::read_dir(destination)?.next().is_some() {
        return Err(refused());
    }
    let locked_catalog = guard.catalog_recovery_input(source)?;
    let source_version = guard.target(source)?.metadata()?;
    for entry in fs::read_dir(source)? {
        let name = entry?.file_name();
        if name != CATALOG_FILE_NAME && name != JOURNAL_FILE_NAME {
            return Err(refused());
        }
    }
    let mut pair = [
        (CATALOG_FILE_NAME, CATALOG_COPY_FILE_NAME, locked_catalog),
        (
            JOURNAL_FILE_NAME,
            COPY_JOURNAL_FILE_NAME,
            guard.private_input(source, JOURNAL_FILE_NAME)?,
        ),
    ];
    let versions = [pair[0].2.metadata()?, pair[1].2.metadata()?];
    if versions.iter().any(|metadata| metadata.len() == 0) {
        return Err(refused());
    }
    for ((_, name, input), version) in pair.iter_mut().zip(&versions) {
        let mut output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(destination.join(name))?;
        if io::copy(&mut input.take(version.len()), &mut output)? != version.len() {
            return Err(refused());
        }
        output.sync_all()?;
    }
    for ((name, _, input), version) in pair.iter().zip(&versions) {
        let current = guard.private_input(source, name)?.metadata()?;
        if !same_version(version, &input.metadata()?) || !same_version(version, &current) {
            return Err(refused());
        }
    }
    if !same_version(&source_version, &guard.target(source)?.metadata()?) {
        return Err(refused());
    }
    fs::File::open(destination)?.sync_all()
}
