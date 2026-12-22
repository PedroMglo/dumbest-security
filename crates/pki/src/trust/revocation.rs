//! Bounded, complete issuer CRLs supplied with the synthetic bundle.
use crate::{parse, Refusal};
use ds_domain::x509::{recorded_crl_sizes_fit, CrlCheck, RevocationEvidence, VerifiedUsage};
use std::{borrow::Cow, collections::BTreeSet};
use webpki::{CertRevocationList, OwnedCertRevocationList};
use x509_parser::{
    extensions::ParsedExtension,
    revocation_list::CertificateRevocationList,
    x509::{ReasonCode, X509Version},
};

pub(super) struct Crls<'a> {
    pub lists: Vec<CertRevocationList<'static>>,
    pub current: bool,
    parsed: Vec<CertificateRevocationList<'a>>,
}

pub(super) fn split_crls<'a>(
    input: &'a [u8],
    sizes: &[usize],
    observed: i64,
) -> Result<(&'a [u8], Crls<'a>), Refusal> {
    let tail_len = sizes
        .iter()
        .copied()
        .try_fold(0usize, usize::checked_add)
        .ok_or(Refusal::Size)?;
    let cert_len = input
        .len()
        .checked_sub(tail_len)
        .ok_or(Refusal::Malformed)?;
    let (certs, tail) = input.split_at(cert_len);
    Ok((certs, read_crls(tail, sizes, observed)?))
}

pub(super) fn read_crls<'a>(
    mut tail: &'a [u8],
    sizes: &[usize],
    observed: i64,
) -> Result<Crls<'a>, Refusal> {
    if !recorded_crl_sizes_fit(sizes.iter().map(|&size| size as u64)) {
        return Err(Refusal::Size);
    }
    if sizes.iter().sum::<usize>() != tail.len() {
        return Err(Refusal::Size);
    }
    let inputs = sizes.iter().map(|&size| {
        let (der, rest) = tail.split_at(size);
        tail = rest;
        der
    });
    parse_crls(inputs, observed)
}

pub(super) fn parse_crls<'a>(
    inputs: impl ExactSizeIterator<Item = &'a [u8]>,
    observed: i64,
) -> Result<Crls<'a>, Refusal> {
    let mut issuers = BTreeSet::new();
    let mut lists = Vec::with_capacity(inputs.len());
    let mut parsed = Vec::with_capacity(inputs.len());
    let mut current = true;
    for der in inputs {
        let crl = parse_crl(der)?;
        if !issuers.insert(crl.issuer().as_raw().to_vec()) {
            // WebPKI checks the first authoritative list. Refuse competing
            // lists so their order cannot select a different revocation state.
            return Err(Refusal::Duplicate);
        }
        let this_update = crl.last_update().timestamp();
        let next_update = crl.next_update().ok_or(Refusal::Malformed)?.timestamp();
        if next_update <= this_update {
            return Err(Refusal::Malformed);
        }
        current &= (this_update..next_update).contains(&observed);
        let owned = OwnedCertRevocationList::from_der(der).map_err(|_| Refusal::Malformed)?;
        lists.push(owned.into());
        parsed.push(crl);
    }
    Ok(Crls {
        lists,
        current,
        parsed,
    })
}

impl Crls<'_> {
    pub(super) fn path_evidence(
        &self,
        certificates: &[Cow<'_, [u8]>],
        path: &[usize],
        usage: Option<VerifiedUsage>,
        recheck_signatures: bool,
    ) -> Option<RevocationEvidence> {
        if !self.current {
            return None;
        }
        let checks = path
            .windows(2)
            .map(|pair| {
                let [certificate, issuer] = <[usize; 2]>::try_from(pair).ok()?;
                let child = parse(certificates.get(certificate)?.as_ref()).ok()?;
                let signer = parse(certificates.get(issuer)?.as_ref()).ok()?;
                let subject = signer.subject().as_raw();
                if child.issuer().as_raw() != subject
                    || signer
                        .key_usage()
                        .ok()?
                        .is_some_and(|usage| !usage.value.crl_sign())
                {
                    return None;
                }
                // The input accepts complete direct lists and one list per encoded issuer.
                let (list, crl) = self
                    .parsed
                    .iter()
                    .enumerate()
                    .find(|(_, crl)| crl.issuer().as_raw() == subject)?;
                if recheck_signatures {
                    crl.verify_signature(signer.public_key()).ok()?;
                }
                let revoked_at = self.lists[list]
                    .find_serial(child.raw_serial())
                    .ok()?
                    .map(|entry| i64::try_from(entry.revocation_date.as_secs()))
                    .transpose()
                    .ok()?;
                Some(CrlCheck {
                    certificate,
                    issuer,
                    list,
                    this_update: crl.last_update().timestamp(),
                    next_update: crl.next_update()?.timestamp(),
                    revoked_at,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(RevocationEvidence {
            path: path.to_vec(),
            usage,
            checks,
        })
    }
}

fn parse_crl(der: &[u8]) -> Result<CertificateRevocationList<'_>, Refusal> {
    let crl = crate::crl::parse_envelope(der)?;
    if crl.version() != Some(X509Version::V2)
        || crl.tbs_cert_list.extensions_map().is_err()
        || crl.extensions().iter().any(|extension| {
            !matches!(
                extension.parsed_extension(),
                ParsedExtension::AuthorityKeyIdentifier(_) | ParsedExtension::CRLNumber(_)
            )
        })
    {
        return Err(Refusal::Malformed);
    }
    let mut serials = BTreeSet::new();
    for revoked in crl.iter_revoked_certificates() {
        if revoked.revocation_date > crl.last_update()
            || revoked.extensions_map().is_err()
            || revoked
                .extensions()
                .iter()
                .any(|extension| match extension.parsed_extension() {
                    ParsedExtension::ReasonCode(reason) => *reason == ReasonCode::RemoveFromCRL,
                    ParsedExtension::InvalidityDate(_) => false,
                    _ => true,
                })
        {
            return Err(Refusal::Malformed);
        }
        if !serials.insert(revoked.serial()) {
            return Err(Refusal::Duplicate);
        }
    }
    Ok(crl)
}
