//! Shape and framing checks for explicitly selected X.509 revocation lists.
use crate::{decode_pem_blocks, visit_pem_blocks, Refusal};
use ds_domain::x509::{MAX_CRL_BUNDLE_BYTES, MAX_CRL_BYTES, MAX_ITEMS};
use std::borrow::Cow;
use x509_parser::{parse_x509_crl, revocation_list::CertificateRevocationList};

pub const PEM_BEGIN: &str = "-----BEGIN X509 CRL-----";
const PEM_END: &str = "-----END X509 CRL-----";

/// Check the shape of one complete PEM list without evaluating trust.
pub fn recognize_pem(input: &[u8]) -> bool {
    decode_pem(input).is_ok_and(|der| parse_envelope(&der).is_ok())
}

/// Recognize a whole PEM bundle of at least two structurally complete lists.
pub fn recognize_pem_bundle(input: &[u8]) -> bool {
    if input.len() > MAX_CRL_BUNDLE_BYTES {
        return false;
    }
    let mut count = 0;
    visit_pem_blocks(
        input,
        MAX_ITEMS,
        MAX_CRL_BYTES,
        |_| false,
        |line| (line == PEM_BEGIN).then_some((PEM_END, ())),
        |(), der| {
            parse_envelope(&der)?;
            count += 1;
            Ok(())
        },
    )
    .is_ok()
        && count >= 2
}

pub(super) struct RecordedCrls<'a> {
    pub lists: Vec<Cow<'a, [u8]>>,
    pub file_counts: Vec<u8>,
}

pub(super) fn decode_recorded_files<'a>(inputs: &[&'a [u8]]) -> Result<RecordedCrls<'a>, Refusal> {
    let mut lists = Vec::new();
    let mut file_counts = Vec::with_capacity(inputs.len());
    for &input in inputs {
        let remaining = MAX_ITEMS - lists.len();
        if remaining == 0 {
            return Err(Refusal::Size);
        }
        let start = lists.len();
        if input.first() == Some(&0x30) {
            lists.push(Cow::Borrowed(input));
        } else {
            let blocks = decode_pem_blocks(input, PEM_BEGIN, PEM_END, remaining, MAX_CRL_BYTES)?;
            lists.extend(
                blocks
                    .into_iter()
                    .map(|mut bytes| Cow::Owned(std::mem::take(&mut *bytes))),
            );
        }
        if lists.len() == start {
            return Err(Refusal::Malformed);
        }
        file_counts.push((lists.len() - start) as u8);
    }
    Ok(RecordedCrls { lists, file_counts })
}

fn decode_pem(input: &[u8]) -> Result<Vec<u8>, Refusal> {
    if input.len() > MAX_CRL_BYTES {
        return Err(Refusal::Size);
    }
    decode_pem_blocks(input, PEM_BEGIN, PEM_END, 1, MAX_CRL_BYTES)?
        .pop()
        .map(|mut bytes| std::mem::take(&mut *bytes))
        .ok_or(Refusal::Malformed)
}

pub(super) fn parse_envelope(der: &[u8]) -> Result<CertificateRevocationList<'_>, Refusal> {
    if der.is_empty() || der.len() > MAX_CRL_BYTES {
        return Err(Refusal::Size);
    }
    let (tail, crl) = parse_x509_crl(der).map_err(|_| Refusal::Malformed)?;
    if !tail.is_empty()
        || crl.signature_value.unused_bits != 0
        || crl.signature_value.data.is_empty()
        || crl.signature_algorithm != crl.tbs_cert_list.signature
    {
        return Err(Refusal::Malformed);
    }
    Ok(crl)
}
