//! Resolve matching entry UUIDs before producing redacted comparison evidence.
use super::read_verified;
use crate::kdbx::{
    authentication::{authenticate, composite_key, MAX_DATABASE_BYTES, MAX_PASSWORD_BYTES},
    key_file,
};
use ds_domain::keepass::{EntryMatch, KeepassComparison, KeepassSnapshot};
use ds_isolation::LocalFilesAndPipeGuard;
use zeroize::Zeroizing;

const PASSWORD_FRAME_LIMIT: usize = 2 * (2 + MAX_PASSWORD_BYTES);
type KeyPart = Zeroizing<[u8; 32]>;
type Databases = [Zeroizing<Vec<u8>>; 2];

pub enum Capture {
    Earlier,
    Later,
}

pub enum ComparisonInput<'a> {
    Password(LocalFilesAndPipeGuard<'a, 2>),
    KeyFile(LocalFilesAndPipeGuard<'a, 3>),
    CaptureKeyFile(LocalFilesAndPipeGuard<'a, 3>, Capture),
    KeyFiles(LocalFilesAndPipeGuard<'a, 4>),
}

impl ComparisonInput<'_> {
    fn read(self, pipe: &mut [u8]) -> Option<(Databases, usize, [Option<KeyPart>; 2])> {
        match self {
            Self::Password(guard) => {
                let (databases, len) = guard.read_owned_files([MAX_DATABASE_BYTES; 2], pipe)?;
                Some((databases, len, [None, None]))
            }
            Self::KeyFile(guard) => {
                let (databases, len, key) = read_one_key(guard, pipe)?;
                Some((databases, len, [Some(key.clone()), Some(key)]))
            }
            Self::CaptureKeyFile(guard, capture) => {
                let (databases, len, key) = read_one_key(guard, pipe)?;
                let keys = match capture {
                    Capture::Earlier => [Some(key), None],
                    Capture::Later => [None, Some(key)],
                };
                Some((databases, len, keys))
            }
            Self::KeyFiles(guard) => {
                let ([earlier, later, first_key, second_key], len) = guard.read_owned_files(
                    [
                        MAX_DATABASE_BYTES,
                        MAX_DATABASE_BYTES,
                        key_file::MAX_KEY_FILE_BYTES,
                        key_file::MAX_KEY_FILE_BYTES,
                    ],
                    pipe,
                )?;
                let first_key = key_file::read(&first_key)?;
                let second_key = key_file::read(&second_key)?;
                Some(([earlier, later], len, [Some(first_key), Some(second_key)]))
            }
        }
    }
}

fn read_one_key(
    guard: LocalFilesAndPipeGuard<'_, 3>,
    pipe: &mut [u8],
) -> Option<(Databases, usize, KeyPart)> {
    let ([earlier, later, key], len) = guard.read_owned_files(
        [
            MAX_DATABASE_BYTES,
            MAX_DATABASE_BYTES,
            key_file::MAX_KEY_FILE_BYTES,
        ],
        pipe,
    )?;
    Some(([earlier, later], len, key_file::read(&key)?))
}

fn password_frame(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<2>()?;
    let size = usize::from(u16::from_le_bytes(*length));
    if size > MAX_PASSWORD_BYTES {
        return None;
    }
    rest.split_at_checked(size)
}

fn split_passwords(bytes: &[u8]) -> Option<[&[u8]; 2]> {
    let (earlier, rest) = password_frame(bytes)?;
    let (later, rest) = password_frame(rest)?;
    rest.is_empty().then_some([earlier, later])
}

pub fn compare_files(
    input: ComparisonInput<'_>,
    capture_times: [&str; 2],
    compared_at: &str,
) -> Option<KeepassComparison> {
    compare(input, capture_times, compared_at, false)
}

/// Read two little-endian u16 lengths and their password bytes, in capture order.
/// A zero-length password requires a key file for that capture.
pub fn compare_files_with_separate_passwords(
    input: ComparisonInput<'_>,
    capture_times: [&str; 2],
    compared_at: &str,
) -> Option<KeepassComparison> {
    compare(input, capture_times, compared_at, true)
}

fn compare(
    input: ComparisonInput<'_>,
    capture_times: [&str; 2],
    compared_at: &str,
    separate_passwords: bool,
) -> Option<KeepassComparison> {
    let mut password_bytes = Zeroizing::new([0; PASSWORD_FRAME_LIMIT + 1]);
    let password_limit = if separate_passwords {
        PASSWORD_FRAME_LIMIT
    } else {
        MAX_PASSWORD_BYTES
    };
    let ([earlier, later], password_size, [earlier_key, later_key]) =
        input.read(&mut password_bytes[..=password_limit])?;
    if password_size > password_limit {
        return None;
    }
    let bytes = &password_bytes[..password_size];
    let [earlier_password, later_password] = if separate_passwords {
        split_passwords(bytes)?
    } else {
        [bytes, bytes]
    };
    let first_key = composite_key(earlier_password, earlier_key)?;
    let second_key = composite_key(later_password, later_key)?;
    drop(password_bytes);
    let first = authenticate(&earlier, first_key)?;
    let second = authenticate(&later, second_key)?;
    let (_, first) = read_verified(first)?;
    let (_, second) = read_verified(second)?;
    let matches = first
        .entry_ids
        .iter()
        .enumerate()
        .filter_map(|(earlier, id)| {
            let later = second.entry_ids.iter().position(|other| other == id)?;
            Some(EntryMatch { earlier, later })
        })
        .collect();
    KeepassComparison::new(
        compared_at,
        KeepassSnapshot::new(capture_times[0], first.metadata)?,
        KeepassSnapshot::new(capture_times[1], second.metadata)?,
        matches,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_complete_password_frames_without_splitting_on_delimiters() {
        let earlier = [b'e'; MAX_PASSWORD_BYTES];
        let later = [b'\n'; MAX_PASSWORD_BYTES];
        let mut bytes = Vec::new();
        for password in [earlier, later] {
            bytes.extend_from_slice(&u16::try_from(password.len()).unwrap().to_le_bytes());
            bytes.extend_from_slice(&password);
        }
        assert_eq!(bytes.len(), PASSWORD_FRAME_LIMIT);
        assert_eq!(
            split_passwords(&bytes),
            Some([earlier.as_slice(), later.as_slice()])
        );
        assert!((0..bytes.len()).all(|len| split_passwords(&bytes[..len]).is_none()));
        bytes.push(0);
        assert!(split_passwords(&bytes).is_none());
        assert!(split_passwords(&[1, 1, 0, 0]).is_none());
        assert_eq!(
            split_passwords(b"\0\0\x04\0\xc3\xa9\n\0"),
            Some([b"".as_slice(), b"\xc3\xa9\n\0".as_slice()])
        );
    }
}
