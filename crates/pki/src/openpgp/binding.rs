//! Verify synthetic OpenPGP bindings using the keys in the selected key block.
use super::{curve, mpi, CurveFamily};
use ring::{digest, signature};
use zeroize::Zeroizing;

#[cfg(test)]
mod tests;

const SUBKEY_BINDING: u8 = 0x18;
const PRIMARY_BINDING: u8 = 0x19;

#[derive(Clone, Copy)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn parse(id: u8) -> Option<Self> {
        Some(match id {
            8 => Self::Sha256,
            9 => Self::Sha384,
            10 => Self::Sha512,
            _ => return None,
        })
    }

    fn algorithm(self) -> &'static digest::Algorithm {
        match self {
            Self::Sha256 => &digest::SHA256,
            Self::Sha384 => &digest::SHA384,
            Self::Sha512 => &digest::SHA512,
        }
    }

    fn rsa(self) -> &'static signature::RsaParameters {
        match self {
            Self::Sha256 => &signature::RSA_PKCS1_2048_8192_SHA256,
            Self::Sha384 => &signature::RSA_PKCS1_2048_8192_SHA384,
            Self::Sha512 => &signature::RSA_PKCS1_2048_8192_SHA512,
        }
    }
}

#[derive(Clone, Copy)]
struct Key<'a> {
    body: &'a [u8],
    version: u8,
    created: u32,
    algorithm: u8,
    material: &'a [u8],
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(super) fn v4_fingerprint(body: &[u8]) -> Option<[u8; 20]> {
    let key = Key::parse(body)?;
    if key.version != 4 {
        return None;
    }
    key.fingerprint()?.as_ref().try_into().ok()
}

impl<'a> Key<'a> {
    fn parse(body: &'a [u8]) -> Option<Self> {
        let [version @ (4 | 6), a, b, c, d, algorithm, rest @ ..] = body else {
            return None;
        };
        // The enclosing inventory has already validated the key material.
        let material = if *version == 6 { rest.get(4..)? } else { rest };
        Some(Self {
            body,
            version: *version,
            created: u32::from_be_bytes([*a, *b, *c, *d]),
            algorithm: *algorithm,
            material,
        })
    }

    fn append(self, bytes: &mut Vec<u8>) -> Option<()> {
        if self.version == 4 {
            bytes.push(0x99);
            bytes.extend_from_slice(&u16::try_from(self.body.len()).ok()?.to_be_bytes());
        } else {
            bytes.push(0x9b);
            bytes.extend_from_slice(&u32::try_from(self.body.len()).ok()?.to_be_bytes());
        }
        bytes.extend_from_slice(self.body);
        Some(())
    }

    fn fingerprint(self) -> Option<digest::Digest> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(self.body.len() + 5));
        self.append(&mut bytes)?;
        let hash = if self.version == 4 {
            &digest::SHA1_FOR_LEGACY_USE_ONLY
        } else {
            &digest::SHA256
        };
        Some(digest::digest(hash, &bytes))
    }
}

#[derive(Default)]
struct Subpackets<'a> {
    created: Option<u32>,
    expires_after: Option<u32>,
    issuer: Option<&'a [u8]>,
    flags: Option<&'a [u8]>,
    embedded: Option<&'a [u8]>,
}

impl<'a> Subpackets<'a> {
    fn parse(&mut self, mut input: &'a [u8], hashed: bool) -> Option<()> {
        while !input.is_empty() {
            let (len, rest) = match input {
                [n @ 0..=191, rest @ ..] => (usize::from(*n), rest),
                [n @ 192..=254, low, rest @ ..] => (
                    (usize::from(*n) - 192) * 256 + usize::from(*low) + 192,
                    rest,
                ),
                [255, a, b, c, d, rest @ ..] => (
                    usize::try_from(u32::from_be_bytes([*a, *b, *c, *d])).ok()?,
                    rest,
                ),
                _ => return None,
            };
            let (packet, remaining) = rest.split_at_checked(len)?;
            input = remaining;
            let (&tag, value) = packet.split_first()?;
            let critical = tag & 0x80 != 0;
            match tag & 0x7f {
                2 if hashed => set(
                    &mut self.created,
                    u32::from_be_bytes(value.try_into().ok()?),
                )?,
                3 if hashed => set(
                    &mut self.expires_after,
                    u32::from_be_bytes(value.try_into().ok()?),
                )?,
                27 if hashed && !value.is_empty() => set(&mut self.flags, value)?,
                32 if !value.is_empty() => set(&mut self.embedded, value)?,
                33 if hashed => set(&mut self.issuer, value)?,
                _ if !critical => {}
                _ => return None,
            }
        }
        Some(())
    }
}

fn set<T>(field: &mut Option<T>, value: T) -> Option<()> {
    if field.is_some() {
        return None;
    }
    *field = Some(value);
    Some(())
}

struct BindingSignature<'a> {
    version: u8,
    algorithm: u8,
    hash: Hash,
    hashed_packet: &'a [u8],
    subpackets: Subpackets<'a>,
    digest_prefix: &'a [u8; 2],
    salt: &'a [u8],
    signature: &'a [u8],
}

fn subpacket_section(input: &[u8], version: u8) -> Option<(&[u8], &[u8])> {
    let (size, rest) = if version == 4 {
        let (size, rest) = input.split_first_chunk::<2>()?;
        (usize::from(u16::from_be_bytes(*size)), rest)
    } else {
        let (size, rest) = input.split_first_chunk::<4>()?;
        (usize::try_from(u32::from_be_bytes(*size)).ok()?, rest)
    };
    rest.split_at_checked(size)
}

impl<'a> BindingSignature<'a> {
    fn parse(body: &'a [u8], kind: u8) -> Option<Self> {
        let [version @ (4 | 6), tag, algorithm, hash, input @ ..] = body else {
            return None;
        };
        if *tag != kind {
            return None;
        }
        let hash = Hash::parse(*hash)?;
        let (hashed, rest) = subpacket_section(input, *version)?;
        let hashed_packet = &body[..body.len() - rest.len()];
        let (unhashed, rest) = subpacket_section(rest, *version)?;
        let (digest_prefix, rest) = rest.split_first_chunk::<2>()?;
        let (salt, signature) = if *version == 6 {
            let (&size, rest) = rest.split_first()?;
            if usize::from(size) != hash.algorithm().output_len() / 2 {
                return None;
            }
            rest.split_at_checked(usize::from(size))?
        } else {
            (&[][..], rest)
        };
        let mut subpackets = Subpackets::default();
        subpackets.parse(hashed, true)?;
        subpackets.parse(unhashed, false)?;
        Some(Self {
            version: *version,
            algorithm: *algorithm,
            hash,
            hashed_packet,
            subpackets,
            digest_prefix,
            salt,
            signature,
        })
    }

    fn verify(
        &self,
        primary: Key<'_>,
        subkey: Key<'_>,
        signer: Key<'_>,
        observed: i64,
    ) -> Option<u32> {
        let created = self.subpackets.created?;
        if primary.version != self.version
            || subkey.version != self.version
            || created < primary.created.max(subkey.created)
            || i64::from(created) > observed
            || self.subpackets.expires_after.is_some_and(|duration| {
                duration != 0 && i64::from(created) + i64::from(duration) <= observed
            })
        {
            return None;
        }
        if let Some(issuer) = self.subpackets.issuer {
            let (&version, identifier) = issuer.split_first()?;
            if version != signer.version || identifier != signer.fingerprint()?.as_ref() {
                return None;
            }
        }
        let mut message = Zeroizing::new(Vec::with_capacity(
            self.salt.len()
                + primary.body.len()
                + subkey.body.len()
                + self.hashed_packet.len()
                + 16,
        ));
        message.extend_from_slice(self.salt);
        primary.append(&mut message)?;
        subkey.append(&mut message)?;
        message.extend_from_slice(self.hashed_packet);
        message.extend_from_slice(&[self.version, 0xff]);
        message.extend_from_slice(&u32::try_from(self.hashed_packet.len()).ok()?.to_be_bytes());
        let hash = digest::digest(self.hash.algorithm(), &message);
        if !hash.as_ref().starts_with(self.digest_prefix) {
            return None;
        }
        match (signer.algorithm, self.algorithm) {
            (1 | 3, 1 | 3) => self.rsa(signer.material, &message)?,
            (19, 19) => self.ecdsa(signer.material, &message)?,
            (22, 22) => self.legacy_ed25519(signer.material, hash.as_ref())?,
            (27, 27) => signature::UnparsedPublicKey::new(&signature::ED25519, signer.material)
                .verify(hash.as_ref(), self.signature)
                .ok()?,
            _ => return None,
        }
        Some(created)
    }

    fn rsa(&self, mut material: &[u8], message: &[u8]) -> Option<()> {
        let n = mpi(&mut material)?;
        let e = mpi(&mut material)?;
        if !(256..=1024).contains(&n.len()) {
            return None;
        }
        let mut encoded = self.signature;
        let mut scalar = vec![0; n.len()];
        pad(mpi(&mut encoded)?, &mut scalar)?;
        if !encoded.is_empty() {
            return None;
        }
        signature::RsaPublicKeyComponents { n, e }
            .verify(self.hash.rsa(), message, &scalar)
            .ok()
    }

    fn ecdsa(&self, mut material: &[u8], message: &[u8]) -> Option<()> {
        let (CurveFamily::Nist, width) = curve(&mut material)? else {
            return None;
        };
        let point = mpi(&mut material)?;
        let algorithm = match (width, self.hash) {
            (65, Hash::Sha256) => &signature::ECDSA_P256_SHA256_FIXED,
            (97, Hash::Sha384) => &signature::ECDSA_P384_SHA384_FIXED,
            _ => return None,
        };
        let width = width - 1;
        let mut scalar = [0; 96];
        let (r, s) = scalar[..width].split_at_mut(width / 2);
        let mut encoded = self.signature;
        pad(mpi(&mut encoded)?, r)?;
        pad(mpi(&mut encoded)?, s)?;
        if !encoded.is_empty() {
            return None;
        }
        signature::UnparsedPublicKey::new(algorithm, point)
            .verify(message, &scalar[..width])
            .ok()
    }

    fn legacy_ed25519(&self, mut material: &[u8], hash: &[u8]) -> Option<()> {
        let (CurveFamily::LegacyEd25519, 33) = curve(&mut material)? else {
            return None;
        };
        let point = mpi(&mut material)?.strip_prefix(&[0x40])?;
        let mut scalar = [0; 64];
        let (r, s) = scalar.split_at_mut(32);
        let mut encoded = self.signature;
        pad(legacy_mpi(&mut encoded)?, r)?;
        pad(legacy_mpi(&mut encoded)?, s)?;
        if !encoded.is_empty() {
            return None;
        }
        signature::UnparsedPublicKey::new(&signature::ED25519, point)
            .verify(hash, &scalar)
            .ok()
    }
}

fn legacy_mpi<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    if let Some(bytes) = input.strip_prefix(&[1, 0]) {
        // Some v4 implementations use a fixed-width opaque MPI.
        let (value, remaining) = bytes.split_at_checked(32)?;
        *input = remaining;
        Some(value)
    } else {
        mpi(input)
    }
}

fn pad(value: &[u8], output: &mut [u8]) -> Option<()> {
    let start = output.len().checked_sub(value.len())?;
    output[start..].copy_from_slice(value);
    Some(())
}

/// Confirm the forward binding, and the back signature when the subkey can
/// sign. An RSA general-purpose subkey can declare only encryption in flags.
pub(super) fn check(
    primary: &[u8],
    subkey: &[u8],
    signature: &[u8],
    observed: i64,
) -> Option<(u32, bool)> {
    let primary = Key::parse(primary)?;
    let subkey = Key::parse(subkey)?;
    let forward = BindingSignature::parse(signature, SUBKEY_BINDING)?;
    let created = forward.verify(primary, subkey, primary, observed)?;
    let flags = forward.subpackets.flags;
    let encryption_flags = flags.is_some_and(|flags| {
        flags[0] != 0 && flags[0] & !0x0c == 0 && flags[1..].iter().all(|&b| b == 0)
    });
    let requires_back_signature = match subkey.algorithm {
        2 | 18 | 25 | 26 if flags.is_none() || encryption_flags => false,
        1 if encryption_flags => false,
        _ => true,
    };
    if requires_back_signature {
        let back = BindingSignature::parse(forward.subpackets.embedded?, PRIMARY_BINDING)?;
        if back.subpackets.embedded.is_some()
            || back.verify(primary, subkey, subkey, observed)? > created
        {
            return None;
        }
    }
    Some((created, requires_back_signature))
}
