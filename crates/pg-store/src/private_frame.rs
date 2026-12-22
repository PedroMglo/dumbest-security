//! One versioned request from a trusted launcher to the private TCP broker.
use std::io::{self, Read, Write};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"DSPGTCP\x01";
pub const MAX_CA_BYTES: usize = crate::private_tls::MAX_CERTIFICATE_BYTES;
pub const MAX_PASSWORD_BYTES: usize = crate::private_tls::MAX_PASSWORD_BYTES;
const MAX_PROJECTION: usize = ds_domain::identity_lineage::snapshot::comparison::MAX_BYTES;

fn valid_lengths(ca: usize, password: usize, projection: usize, cap: usize) -> bool {
    (1..=MAX_CA_BYTES).contains(&ca)
        && (1..=MAX_PASSWORD_BYTES).contains(&password)
        && projection <= cap
        && projection <= MAX_PROJECTION
}

/// Write a request to the broker's anonymous input pipe. Close the writer
/// before reading the reply. The broker checks limits for the chosen operation.
pub fn write(
    mut output: impl Write,
    ca: &[u8],
    password: &[u8],
    projection: &[u8],
) -> io::Result<()> {
    if !valid_lengths(ca.len(), password.len(), projection.len(), MAX_PROJECTION) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    output.write_all(MAGIC)?;
    output.write_all(&(ca.len() as u32).to_be_bytes())?;
    output.write_all(&(password.len() as u16).to_be_bytes())?;
    output.write_all(&(projection.len() as u32).to_be_bytes())?;
    output.write_all(ca)?;
    output.write_all(password)?;
    output.write_all(projection)
}

pub struct Frame {
    pub ca: Vec<u8>,
    pub password: Zeroizing<Vec<u8>>,
    pub projection: Zeroizing<Vec<u8>>,
}

fn zeroed(size: usize) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(size).ok()?;
    bytes.resize(size, 0);
    Some(bytes)
}

/// Read exactly one bounded frame. This function owns the sensitive buffers
/// as soon as the read begins, including on partial or rejected input.
pub fn read(mut input: impl Read, cap: usize) -> Option<Frame> {
    let mut magic = [0; 8];
    let mut ca = [0; 4];
    let mut password = [0; 2];
    let mut projection = [0; 4];
    input.read_exact(&mut magic).ok()?;
    if &magic != MAGIC {
        return None;
    }
    input.read_exact(&mut ca).ok()?;
    input.read_exact(&mut password).ok()?;
    input.read_exact(&mut projection).ok()?;
    let ca = u32::from_be_bytes(ca) as usize;
    let password = usize::from(u16::from_be_bytes(password));
    let projection = u32::from_be_bytes(projection) as usize;
    if !valid_lengths(ca, password, projection, cap) {
        return None;
    }
    let mut frame = Frame {
        ca: zeroed(ca)?,
        password: Zeroizing::new(zeroed(password)?),
        projection: Zeroizing::new(zeroed(projection)?),
    };
    input.read_exact(&mut frame.ca).ok()?;
    input.read_exact(&mut frame.password).ok()?;
    input.read_exact(&mut frame.projection).ok()?;
    match input.read(&mut Zeroizing::new([0u8; 1])[..]) {
        Ok(0) => Some(frame),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_ambiguous_frames_before_returning_metadata() {
        let mut bytes = Vec::new();
        write(&mut bytes, b"ca", b"password", b"typed projection").unwrap();
        assert!(bytes[..7] == *b"DSPGTCP" && bytes[7] == 1);
        let frame = read(bytes.as_slice(), 16).unwrap();
        assert_eq!(&*frame.password, b"password");
        assert_eq!(&*frame.projection, b"typed projection");
        assert!(read(bytes.as_slice(), 0).is_none());
        for end in 0..bytes.len() {
            assert!(read(&bytes[..end], 16).is_none());
        }
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(read(extra.as_slice(), 16).is_none());
        bytes[7] += 1;
        assert!(read(bytes.as_slice(), 16).is_none());
        let mut invalid = Vec::new();
        assert!(write(&mut invalid, b"ca", &[0; MAX_PASSWORD_BYTES + 1], b"").is_err());
        assert!(invalid.is_empty());
    }
}
