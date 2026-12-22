//! Compare the public portion of a proved request and a selected certificate offline.
use crate::{
    algorithm, decode_pem_blocks, der_format::decode_request_pem, parse, verified_request,
    CERTIFICATE_PEM_BEGIN, CERTIFICATE_PEM_END,
};
use ds_domain::x509::request::{Comparison, MAX_FILE_BYTES};
use ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard};
use zeroize::Zeroizing;

pub fn compare(guard: LocalFilesGuard<'_>, observed_at: i64) -> Option<Comparison> {
    let mut request = Zeroizing::new(vec![0; MAX_FILE_BYTES + 1]);
    let mut certificate = Zeroizing::new(vec![0; MAX_FILE_BYTES + 1]);
    let [request_len, certificate_len] = guard.read_pair_into([&mut request, &mut certificate])?;
    compare_inputs(
        request.get(..request_len)?,
        certificate.get(..certificate_len)?,
        observed_at,
    )
}

pub fn compare_recorded(
    guard: VersionedLocalFilesGuard<'_>,
    observed_at: i64,
) -> Option<Comparison> {
    let mut request = Zeroizing::new(vec![0; MAX_FILE_BYTES + 1]);
    let mut certificate = Zeroizing::new(vec![0; MAX_FILE_BYTES + 1]);
    let lengths =
        guard.read_into([request.as_mut_slice(), certificate.as_mut_slice()].into_iter())?;
    let [request_len, certificate_len]: [usize; 2] = lengths.try_into().ok()?;
    compare_inputs(
        request.get(..request_len)?,
        certificate.get(..certificate_len)?,
        observed_at,
    )
}

fn compare_inputs(request: &[u8], certificate: &[u8], observed_at: i64) -> Option<Comparison> {
    if request.len() > MAX_FILE_BYTES || certificate.len() > MAX_FILE_BYTES {
        return None;
    }
    let request_pem = if request.first() == Some(&0x30) {
        None
    } else {
        let begin = std::str::from_utf8(request)
            .ok()?
            .lines()
            .find(|line| !line.is_empty())?;
        Some(decode_request_pem(request, begin)?)
    };
    let certificate_pem = if certificate.first() == Some(&0x30) {
        None
    } else {
        Some(
            decode_pem_blocks(
                certificate,
                CERTIFICATE_PEM_BEGIN,
                CERTIFICATE_PEM_END,
                1,
                MAX_FILE_BYTES,
            )
            .ok()?
            .pop()?,
        )
    };
    let request = verified_request(request_pem.as_deref().map_or(request, Vec::as_slice)).ok()?;
    let certificate = parse(
        certificate_pem
            .as_deref()
            .map_or(certificate, Vec::as_slice),
    )
    .ok()?;
    let request_key = &request.certification_request_info.subject_pki;
    let certificate_key = certificate.public_key();
    Comparison::new(
        observed_at,
        algorithm(request_key),
        algorithm(certificate_key),
        request_key.raw == certificate_key.raw,
    )
}
