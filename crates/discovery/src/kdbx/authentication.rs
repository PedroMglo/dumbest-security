//! Authenticate a synthetic KDBX 4 envelope with explicit key components.
use super::{
    key_file, parse_header, Argon2Parameters, Header, KeyDerivation, ParsedHeader, MAX_INPUT,
};
use aes::{
    cipher::{BlockCipherEncrypt, KeyInit},
    Aes256Enc, Block,
};
use argon2::{Algorithm, Argon2, Block as Argon2Block, Params, Version};
use ds_domain::graph::ValidatedGraph;
use ds_isolation::{LocalFileAndPipeGuard, LocalFilesAndPipeGuard};
use hmac::{Hmac, Mac};
use serde::Serialize;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

pub const MAX_DATABASE_BYTES: usize = 4 * 1024 * 1024;
pub(super) const MAX_PASSWORD_BYTES: usize = 256;
const MAX_AES_ROUNDS: u64 = 2_000_000;
const MAX_ARGON2_MEMORY_BYTES: u64 = 128 * 1024 * 1024;
const MAX_ARGON2_ITERATIONS: u64 = 64;
const MAX_ARGON2_LANES: u32 = 16;
const MAX_ARGON2_MEMORY_PASSES: u64 = 1024 * 1024 * 1024;
pub(super) const MAX_BLOCKS: u32 = 4096;
const MAC_BYTES: usize = 32;

#[derive(Serialize)]
pub struct AuthenticatedEnvelope {
    pub(super) header: Header,
    ciphertext_blocks: u64,
}

impl AuthenticatedEnvelope {
    pub fn graph(&self, at: &str) -> Option<ValidatedGraph> {
        self.header.graph(at)
    }
}

pub enum VaultInput<'a> {
    Password(LocalFileAndPipeGuard<'a>),
    KeyFile(LocalFilesAndPipeGuard<'a, 2>),
}

impl<'a> From<LocalFileAndPipeGuard<'a>> for VaultInput<'a> {
    fn from(guard: LocalFileAndPipeGuard<'a>) -> Self {
        Self::Password(guard)
    }
}

pub fn authenticate_file<'a>(input: impl Into<VaultInput<'a>>) -> Option<AuthenticatedEnvelope> {
    with_input(input.into(), |database, composite| {
        Some(authenticate(database, composite)?.report)
    })
}

pub(super) fn with_input<T>(
    input: VaultInput<'_>,
    process: impl FnOnce(&[u8], Zeroizing<[u8; 32]>) -> Option<T>,
) -> Option<T> {
    let mut password = Zeroizing::new([0; MAX_PASSWORD_BYTES + 1]);
    let (database, password_size, file_key) = match input {
        VaultInput::Password(guard) => {
            let ([database], password_size) =
                guard.read_owned_files([MAX_DATABASE_BYTES], password.as_mut())?;
            (database, password_size, None)
        }
        VaultInput::KeyFile(guard) => {
            let ([database, key_file_bytes], password_size) = guard.read_owned_files(
                [MAX_DATABASE_BYTES, key_file::MAX_KEY_FILE_BYTES],
                password.as_mut(),
            )?;
            let key = key_file::read(&key_file_bytes)?;
            (database, password_size, Some(key))
        }
    };
    let composite = composite_key(password.get(..password_size)?, file_key)?;
    drop(password);
    process(&database, composite)
}

pub(super) fn composite_key(
    password: &[u8],
    file_key: Option<Zeroizing<[u8; 32]>>,
) -> Option<Zeroizing<[u8; 32]>> {
    if password.len() > MAX_PASSWORD_BYTES || (password.is_empty() && file_key.is_none()) {
        return None;
    }
    let text = std::str::from_utf8(password).ok()?;
    let mut composite = Sha256::new();
    if !text.is_empty() {
        let component = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(text.as_bytes())));
        composite.update(component.as_ref());
    }
    if let Some(key) = file_key {
        composite.update(key.as_ref());
    }
    Some(Zeroizing::new(composite.finalize().into()))
}

pub(super) struct VerifiedEnvelope<'a> {
    pub(super) report: AuthenticatedEnvelope,
    pub(super) master_seed: &'a [u8; 32],
    pub(super) iv: &'a [u8],
    pub(super) transformed_key: Zeroizing<[u8; 32]>,
    ciphertext: &'a [u8],
}

impl VerifiedEnvelope<'_> {
    pub(super) fn ciphertext(&self) -> Option<Zeroizing<Vec<u8>>> {
        let mut ciphertext = self.ciphertext;
        let mut bytes = Zeroizing::new(Vec::new());
        bytes.try_reserve_exact(ciphertext.len()).ok()?;
        for _ in 0..self.report.ciphertext_blocks {
            bytes.extend_from_slice(read_block(&mut ciphertext)?.data);
        }
        Some(bytes)
    }
}

pub(super) fn authenticate(
    database: &[u8],
    composite: Zeroizing<[u8; 32]>,
) -> Option<VerifiedEnvelope<'_>> {
    let ParsedHeader {
        mut report,
        frame,
        master_seed,
        iv,
        kdf_salt,
        ..
    } = parse_header(&database[..database.len().min(MAX_INPUT)])?;
    if report.major_version != 4 {
        return None;
    }
    let tail = database.get(frame.len() + MAC_BYTES..)?;
    let (header_tag, ciphertext) = tail.split_first_chunk::<MAC_BYTES>()?;
    let transformed_key = transform_composite(composite, &report.kdf, kdf_salt)?;
    let base_key = Zeroizing::new(<[u8; 64]>::from(
        Sha512::new()
            .chain_update(master_seed)
            .chain_update(transformed_key.as_ref())
            .chain_update([1])
            .finalize(),
    ));
    let header_key = block_key(&base_key, u64::MAX);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(header_key.as_ref()).ok()?;
    mac.update(frame);
    mac.verify_slice(header_tag).ok()?;
    let ciphertext_blocks = authenticate_blocks(ciphertext, &base_key)?;
    report.header_hmac_checked = true;
    Some(VerifiedEnvelope {
        report: AuthenticatedEnvelope {
            header: report,
            ciphertext_blocks,
        },
        master_seed,
        iv,
        transformed_key,
        ciphertext,
    })
}

fn transform_composite(
    composite: Zeroizing<[u8; 32]>,
    derivation: &KeyDerivation,
    salt: &[u8],
) -> Option<Zeroizing<[u8; 32]>> {
    match derivation {
        KeyDerivation::AesKdf { rounds } if *rounds <= MAX_AES_ROUNDS => {
            transform_aes(composite, salt.try_into().ok()?, *rounds)
        }
        KeyDerivation::Argon2d(parameters) | KeyDerivation::Argon2id(parameters) => {
            let algorithm = if matches!(derivation, KeyDerivation::Argon2d(_)) {
                Algorithm::Argon2d
            } else {
                Algorithm::Argon2id
            };
            transform_argon2(&composite, salt, argon2_context(algorithm, parameters)?)
        }
        _ => None,
    }
}

pub(super) fn transform_aes(
    mut composite: Zeroizing<[u8; 32]>,
    seed: &[u8; 32],
    rounds: u64,
) -> Option<Zeroizing<[u8; 32]>> {
    let cipher = Aes256Enc::new(seed.into());
    let (left, right) = composite.split_at_mut(16);
    let left: &mut Block = left.try_into().ok()?;
    let right: &mut Block = right.try_into().ok()?;
    for _ in 0..rounds {
        cipher.encrypt_block(left);
        cipher.encrypt_block(right);
    }
    Some(Zeroizing::new(Sha256::digest(composite.as_ref()).into()))
}

fn argon2_context(algorithm: Algorithm, cost: &Argon2Parameters) -> Option<Argon2<'static>> {
    if cost.memory_bytes > MAX_ARGON2_MEMORY_BYTES
        || cost.iterations > MAX_ARGON2_ITERATIONS
        || cost.parallelism > MAX_ARGON2_LANES
        || cost.memory_bytes * cost.iterations > MAX_ARGON2_MEMORY_PASSES
    {
        return None;
    }
    let version = Version::try_from(cost.version).ok()?;
    // KDBX declares bytes. KeePassXC converts them to whole KiB before Argon2.
    let memory_kib = u32::try_from(cost.memory_bytes / 1024).ok()?;
    let iterations = u32::try_from(cost.iterations).ok()?;
    let params = Params::new(memory_kib, iterations, cost.parallelism, Some(32)).ok()?;
    Some(Argon2::new(algorithm, version, params))
}

fn transform_argon2(
    composite: &[u8; 32],
    salt: &[u8],
    argon2: Argon2<'_>,
) -> Option<Zeroizing<[u8; 32]>> {
    let mut memory = Zeroizing::new(Vec::new());
    let blocks = argon2.params().block_count();
    memory.try_reserve_exact(blocks).ok()?;
    memory.resize(blocks, Argon2Block::default());
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into_with_memory(composite, salt, key.as_mut(), memory.as_mut_slice())
        .ok()?;
    Some(key)
}

fn block_key(base_key: &[u8; 64], index: u64) -> Zeroizing<[u8; 64]> {
    Zeroizing::new(
        Sha512::new()
            .chain_update(index.to_le_bytes())
            .chain_update(base_key)
            .finalize()
            .into(),
    )
}

struct CiphertextBlock<'a> {
    tag: &'a [u8; MAC_BYTES],
    length: &'a [u8; 4],
    data: &'a [u8],
}

fn read_block<'a>(ciphertext: &mut &'a [u8]) -> Option<CiphertextBlock<'a>> {
    let (tag, rest) = ciphertext.split_first_chunk::<MAC_BYTES>()?;
    let (length, rest) = rest.split_first_chunk::<4>()?;
    let size = usize::try_from(i32::from_le_bytes(*length)).ok()?;
    let (data, tail) = rest.split_at_checked(size)?;
    *ciphertext = tail;
    Some(CiphertextBlock { tag, length, data })
}

fn authenticate_blocks(mut ciphertext: &[u8], base_key: &[u8; 64]) -> Option<u64> {
    for index in 0..=u64::from(MAX_BLOCKS) {
        let block = read_block(&mut ciphertext)?;
        let key = block_key(base_key, index);
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.as_ref()).ok()?;
        mac.update(&index.to_le_bytes());
        mac.update(block.length);
        mac.update(block.data);
        mac.verify_slice(block.tag).ok()?;
        if block.data.is_empty() {
            return (index > 0 && ciphertext.is_empty()).then_some(index);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2_cost_limits_apply_before_the_memory_allocation() {
        let cost = |memory_bytes, iterations, parallelism| Argon2Parameters {
            version: 19,
            memory_bytes,
            iterations,
            parallelism,
        };
        let configured = |cost: Argon2Parameters| argon2_context(Algorithm::Argon2id, &cost);
        let max_passes = MAX_ARGON2_MEMORY_PASSES / MAX_ARGON2_MEMORY_BYTES;
        let max = configured(cost(MAX_ARGON2_MEMORY_BYTES, max_passes, MAX_ARGON2_LANES)).unwrap();
        assert_eq!(
            max.params().block_count() * Argon2Block::SIZE,
            usize::try_from(MAX_ARGON2_MEMORY_BYTES).unwrap(),
        );
        assert!(configured(cost(8192, MAX_ARGON2_ITERATIONS, 1)).is_some());
        for refused in [
            cost(MAX_ARGON2_MEMORY_BYTES + 1, 1, 1),
            cost(8192, MAX_ARGON2_ITERATIONS + 1, 1),
            cost(1024 * 1024, 1, MAX_ARGON2_LANES + 1),
            cost(MAX_ARGON2_MEMORY_BYTES, max_passes + 1, 1),
            cost(8192, 1, 2),
            cost(8192, 0, 1),
            cost(u64::MAX, u64::MAX, u32::MAX),
        ] {
            assert!(configured(refused).is_none());
        }
    }
}
