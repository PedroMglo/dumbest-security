#![forbid(unsafe_code)]
//! Authenticate a local preview before emitting the exact archive for extraction.
use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if sealed::run().is_some() {
        return ExitCode::SUCCESS;
    }
    eprintln!(r#"{{"error":"preview_refused"}}"#);
    ExitCode::FAILURE
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod sealed {
    use ds_isolation::OfflineGuard;
    use ring::signature::{UnparsedPublicKey, ED25519};
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};
    use std::{env, io, io::Write};

    const PRODUCT: &str = "dumbest-security";
    const CHANNEL: &str = "local-preview";
    const TARGET: &str = "x86_64-unknown-linux-gnu";
    const MAX_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;
    const MAX_STATEMENT_BYTES: usize = 512;
    const SIGNATURE_BYTES: usize = 64;
    // DER SubjectPublicKeyInfo for an Ed25519 key with absent parameters.
    const ED25519_SPKI_PREFIX: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";
    const PUBLIC_KEY_BYTES: usize = ED25519_SPKI_PREFIX.len() + 32;

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Statement {
        schema_version: u8,
        product: String,
        channel: String,
        target: String,
        sequence: u64,
        archive_bytes: usize,
        archive_sha256: String,
    }

    impl Statement {
        fn describe(sequence: u64, archive: &[u8]) -> Option<Self> {
            gzip_header(archive).then(|| Self {
                schema_version: 1,
                product: PRODUCT.into(),
                channel: CHANNEL.into(),
                target: TARGET.into(),
                sequence,
                archive_bytes: archive.len(),
                archive_sha256: sha256(archive),
            })
        }

        fn accepts(&self, minimum: u64, archive: &[u8]) -> bool {
            self.schema_version == 1
                && self.product == PRODUCT
                && self.channel == CHANNEL
                && self.target == TARGET
                && self.sequence >= minimum
                && self.archive_bytes == archive.len()
                && gzip_header(archive)
                && self.archive_sha256 == sha256(archive)
        }

        fn encode(&self) -> Option<Vec<u8>> {
            let mut statement = serde_json::to_vec(self).ok()?;
            statement.push(b'\n');
            (statement.len() <= MAX_STATEMENT_BYTES).then_some(statement)
        }
    }

    fn gzip_header(archive: &[u8]) -> bool {
        (18..=MAX_ARCHIVE_BYTES).contains(&archive.len()) && archive.starts_with(b"\x1f\x8b\x08")
    }

    fn sha256(bytes: &[u8]) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }

    fn sequence(text: &str) -> Option<u64> {
        let value: u64 = text.parse().ok()?;
        (value != 0 && value.to_string() == text).then_some(value)
    }

    fn verified_archive<'a>(frame: &'a [u8], pin: &str, minimum: u64) -> Option<&'a [u8]> {
        let line = frame
            .iter()
            .take(MAX_STATEMENT_BYTES)
            .position(|&byte| byte == b'\n')?;
        let (signed, rest) = frame.split_at(line + 1);
        let (key, rest) = rest.split_at_checked(PUBLIC_KEY_BYTES)?;
        let (signature, archive) = rest.split_at_checked(SIGNATURE_BYTES)?;
        let ed25519 = key.strip_prefix(ED25519_SPKI_PREFIX)?;
        if pin != sha256(key) {
            return None;
        }
        UnparsedPublicKey::new(&ED25519, ed25519)
            .verify(signed, signature)
            .ok()?;
        let statement: Statement = serde_json::from_slice(signed).ok()?;
        (statement.encode()?.as_slice() == signed && statement.accepts(minimum, archive))
            .then_some(archive)
    }

    pub(super) fn run() -> Option<()> {
        let mut args = env::args_os().skip(1);
        let op = args.next()?;
        let output = io::stdout();
        match op.to_str()? {
            "describe" => {
                let revision = sequence(args.next()?.to_str()?)?;
                if args.next().is_some() {
                    return None;
                }
                let guard = OfflineGuard::enter().ok()?;
                let archive = guard
                    .restrict_to_snapshot_pipe()
                    .ok()?
                    .read(MAX_ARCHIVE_BYTES)?;
                let statement = Statement::describe(revision, &archive)?.encode()?;
                write(output.lock(), &statement)
            }
            "verify" => {
                let pin = args.next()?.into_string().ok()?;
                let minimum = sequence(args.next()?.to_str()?)?;
                if args.next().is_some()
                    || pin.len() != 64
                    || !pin
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
                {
                    return None;
                }
                let guard = OfflineGuard::enter().ok()?;
                guard.require_snapshot_output().ok()?;
                let frame = guard.restrict_to_snapshot_pipe().ok()?.read(
                    MAX_STATEMENT_BYTES + PUBLIC_KEY_BYTES + SIGNATURE_BYTES + MAX_ARCHIVE_BYTES,
                )?;
                write(output.lock(), verified_archive(&frame, &pin, minimum)?)
            }
            _ => None,
        }
    }

    fn write(mut output: impl Write, bytes: &[u8]) -> Option<()> {
        output.write_all(bytes).ok()?;
        output.flush().ok()
    }
}
