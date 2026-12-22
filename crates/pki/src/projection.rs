//! Sealed input framing for synthetic X.509 observations.
use crate::{inspect_input, Refusal, MAX_BUNDLE};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use ds_domain::x509::{BundlePage, MAX_PEM_BUNDLE_BYTES, MAX_PEM_BUNDLE_CERTIFICATES};
use ds_domain::{
    graph::ValidatedGraph,
    x509::{CertificateReferences, Pkcs12Coverage, ReferenceError, X509Snapshot},
};
use ds_isolation::{MemoryGuard, PipeGuard};
use zeroize::Zeroizing;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use {ds_domain::x509::comparison::Comparison, std::borrow::Cow, std::num::NonZeroU16};

pub(super) const MAX_CONTEXT: usize = 4096;

pub fn inspect_synthetic_graph(
    _guard: &MemoryGuard,
    bytes: &[u8],
    observed: i64,
) -> Result<ValidatedGraph, Refusal> {
    project(bytes, observed, None)?
        .graph()
        .ok_or(Refusal::InvalidProjection)
}

pub fn inspect_synthetic_pipe(guard: PipeGuard<'_>, observed: i64) -> Option<ValidatedGraph> {
    inspect_synthetic_snapshot_pipe(guard, observed)?.graph()
}

pub fn inspect_synthetic_snapshot_pipe(
    guard: PipeGuard<'_>,
    observed: i64,
) -> Option<X509Snapshot> {
    let bytes = Zeroizing::new(guard.read(MAX_BUNDLE)?);
    project(&bytes, observed, None).ok()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn inspect_synthetic_snapshot_file(
    guard: ds_isolation::LocalFileGuard<'_>,
    observed: i64,
) -> Option<X509Snapshot> {
    let mut bytes = crate::zeroed_bytes(MAX_BUNDLE + 1).ok()?;
    let len = guard.read_into(&mut bytes)?;
    project(&bytes[..len], observed, None).ok()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedInventory {
    pub certificates: Vec<crate::Certificate>,
    pub file_members: Vec<Vec<u8>>,
    pub unread_encrypted_safes: Vec<Option<NonZeroU16>>,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedInventoryPage {
    pub page: BundlePage,
    pub inventory: RecordedInventory,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedVerification {
    pub leaf: usize,
    pub revocation_checked: bool,
    pub usage: Option<ds_domain::x509::VerifiedUsage>,
    pub validation: crate::PathValidation,
    pub snapshot: Option<X509Snapshot>,
    pub file_members: Vec<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crl_file_counts: Option<Vec<u8>>,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedComparison {
    pub comparison: Comparison,
    pub file_members: [Vec<Vec<u8>>; 2],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_pages: Option<[BundlePage; 2]>,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn inspect_recorded_certificates(
    guard: ds_isolation::VersionedLocalFilesGuard<'_>,
    observed: i64,
) -> Option<RecordedInventory> {
    with_recorded_inputs(guard, None, None, |certificates, _, _| {
        project_recorded_inventory(certificates, observed)
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn project_recorded_inventory(certificates: &[&[u8]], observed: i64) -> Option<RecordedInventory> {
    let bundle = decode_recorded_bundle(
        certificates
            .iter()
            .map(|bytes| crate::decode_inventory_source(bytes)),
    )?;
    let has_unread = bundle.unread_encrypted_safes.iter().any(Option::is_some);
    let inventory = crate::project_inventory(&bundle.certificates, observed, has_unread).ok()?;
    Some(RecordedInventory {
        certificates: inventory.certificates,
        file_members: bundle.file_members,
        unread_encrypted_safes: bundle.unread_encrypted_safes,
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn inspect_recorded_pem_page(
    guard: ds_isolation::VersionedLocalFileGuard<'_>,
    observed: i64,
    start: u16,
) -> Option<RecordedInventoryPage> {
    BundlePage::accepts_start(start).then_some(())?;
    let mut bytes = crate::zeroed_bytes(MAX_PEM_BUNDLE_BYTES + 1).ok()?;
    let len = guard.read_into(&mut bytes)?;
    let (page, bundle) = decode_pem_page(&bytes[..len], start)?;
    let (inventory, _) = crate::project_bundle_with_limit(
        &bundle.certificates,
        observed,
        crate::MAX_ITEMS * crate::MAX_DER,
    )
    .ok()?;
    Some(RecordedInventoryPage {
        page,
        inventory: RecordedInventory {
            certificates: inventory.certificates,
            file_members: bundle.file_members,
            unread_encrypted_safes: bundle.unread_encrypted_safes,
        },
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn decode_pem_page(bytes: &[u8], start: u16) -> Option<(BundlePage, RecordedBundle<'static>)> {
    if bytes.len() > MAX_PEM_BUNDLE_BYTES || !BundlePage::accepts_start(start) {
        return None;
    }
    let mut total = 0u16;
    let mut page_der = Vec::with_capacity(crate::MAX_ITEMS);
    crate::der_format::visit_public_pem(
        bytes,
        usize::from(MAX_PEM_BUNDLE_CERTIFICATES),
        |mut der| {
            if total >= start && usize::from(total - start) < crate::MAX_ITEMS {
                page_der.push(Cow::Owned(std::mem::take(&mut *der)));
            }
            total += 1;
        },
    )
    .ok()?;
    let page = BundlePage { start, total };
    (page_der.len() == page.member_count()?).then_some(())?;
    let bundle = decode_recorded_bundle(std::iter::once(Ok((page_der, None))))?;
    Some((page, bundle))
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn verify_recorded_certificates(
    guard: ds_isolation::VersionedLocalFilesGuard<'_>,
    observed: i64,
) -> Option<RecordedVerification> {
    verify_recorded_inputs(guard, observed, None, false)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn verify_recorded_certificates_with_crls(
    guard: ds_isolation::VersionedLocalFilesGuard<'_>,
    observed: i64,
    certificate_files: usize,
) -> Option<RecordedVerification> {
    verify_recorded_inputs(guard, observed, Some(certificate_files), false)
}

/// Verify public certificates from pinned files, permitting one PKCS#8 envelope per PEM file.
/// The envelope stays in the sealed reader and contributes no verification input.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn verify_recorded_certificates_with_pkcs8_envelope(
    guard: ds_isolation::VersionedLocalFilesGuard<'_>,
    observed: i64,
    certificate_files: Option<usize>,
) -> Option<RecordedVerification> {
    verify_recorded_inputs(guard, observed, certificate_files, true)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn verify_recorded_inputs(
    guard: ds_isolation::VersionedLocalFilesGuard<'_>,
    observed: i64,
    certificate_files: Option<usize>,
    allow_pkcs8: bool,
) -> Option<RecordedVerification> {
    use crate::trust::{
        inspect_certificate, CertificateInput, MAX_RECORDED_POLICY_BYTES,
        MAX_RECORDED_POLICY_HEADER_BYTES,
    };
    let cap = if certificate_files.is_some() {
        MAX_RECORDED_POLICY_HEADER_BYTES
    } else {
        MAX_RECORDED_POLICY_BYTES
    };
    let mut context = crate::zeroed_bytes(cap + 1).ok()?;
    with_recorded_inputs(
        guard,
        certificate_files,
        Some(&mut context),
        |certificate_files, crl_files, context| {
            let bundle = decode_recorded_bundle(certificate_files.iter().map(|bytes| {
                crate::decode_certificate_file(bytes, allow_pkcs8)
                    .map(|certificates| (certificates, None))
            }))?;
            let certificates = bundle.certificates;
            let (header, tail) = split_context(context)?;
            let decoded;
            let (input, crl_file_counts) = match (crl_files, tail) {
                ([], crls) => (CertificateInput::Recorded { certificates, crls }, None),
                (crls, []) => {
                    decoded = crate::crl::decode_recorded_files(crls).ok()?;
                    (
                        CertificateInput::RecordedCrls {
                            certificates,
                            crls: &decoded.lists,
                        },
                        Some(decoded.file_counts),
                    )
                }
                _ => return None,
            };
            let result = inspect_certificate(header, input, observed, true).ok()?;
            Some(RecordedVerification {
                leaf: result.report.leaf,
                revocation_checked: result.report.revocation_checked,
                usage: result.report.usage,
                validation: result.report.validation,
                snapshot: result.snapshot,
                file_members: bundle.file_members,
                crl_file_counts,
            })
        },
    )
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn with_recorded_inputs<T>(
    guard: ds_isolation::VersionedLocalFilesGuard<'_>,
    certificate_files: Option<usize>,
    context: Option<&mut [u8]>,
    project: impl FnOnce(&[&[u8]], &[&[u8]], &[u8]) -> Option<T>,
) -> Option<T> {
    let sizes = guard.file_sizes().collect::<Vec<_>>();
    let count = certificate_files.unwrap_or(sizes.len());
    let (certificates, crls) = sizes.split_at_checked(count)?;
    check_certificate_sizes(certificates.iter().copied())?;
    if certificate_files.is_some() && !ds_domain::x509::recorded_crl_sizes_fit(crls.iter().copied())
    {
        return None;
    }
    let mut buffers = recorded_file_buffers(sizes.into_iter())?;
    let slices = buffers.iter_mut().map(|buffer| buffer.as_mut_slice());
    let (lengths, context): (_, &[u8]) = match context {
        Some(context) => {
            let (lengths, len) = guard.read_into_with_context(slices, context)?;
            (lengths, &context[..len])
        }
        None => (guard.read_into(slices)?, &[]),
    };
    let samples = buffers
        .iter()
        .zip(lengths)
        .map(|(buffer, len)| &buffer[..len])
        .collect::<Vec<_>>();
    let (certificates, crls) = samples.split_at_checked(count)?;
    project(certificates, crls, context)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_certificate_sizes(mut sizes: impl ExactSizeIterator<Item = u64>) -> Option<()> {
    if !(1..=crate::MAX_ITEMS).contains(&sizes.len()) {
        return None;
    }
    let total = sizes.try_fold(0u64, |total, size| {
        (size > 0).then_some(())?;
        total.checked_add(size)
    })?;
    (total <= MAX_BUNDLE as u64).then_some(())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(super) fn recorded_file_buffers(
    sizes: impl ExactSizeIterator<Item = u64>,
) -> Option<Vec<Zeroizing<Vec<u8>>>> {
    let mut buffers = Vec::new();
    buffers.try_reserve_exact(sizes.len()).ok()?;
    for size in sizes {
        let len = usize::try_from(size).ok()?.checked_add(1)?;
        buffers.push(crate::zeroed_bytes(len).ok()?);
    }
    Some(buffers)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(super) fn check_recorded_pair(
    sizes: &[u64],
    selections: [&[usize]; 2],
    fits: impl Fn(&[u64]) -> bool,
) -> Option<()> {
    let mut selected = vec![false; sizes.len()];
    for selection in selections {
        let mut distinct = std::collections::BTreeSet::new();
        let selected_sizes = selection
            .iter()
            .map(|&index| {
                if !distinct.insert(index) {
                    return None;
                }
                *selected.get_mut(index)? = true;
                sizes.get(index).copied()
            })
            .collect::<Option<Vec<_>>>()?;
        if !fits(&selected_sizes) {
            return None;
        }
    }
    selected.into_iter().all(|included| included).then_some(())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct RecordedBundle<'a> {
    certificates: Vec<Cow<'a, [u8]>>,
    file_members: Vec<Vec<u8>>,
    unread_encrypted_safes: Vec<Option<NonZeroU16>>,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn decode_recorded_bundle<'a>(
    inputs: impl ExactSizeIterator<Item = Result<crate::InventorySource<'a>, Refusal>>,
) -> Option<RecordedBundle<'a>> {
    let mut certificates = Vec::new();
    let mut file_members = Vec::with_capacity(inputs.len());
    let mut unread_encrypted_safes = Vec::with_capacity(inputs.len());
    let mut total = 0;
    for input in inputs {
        let (bundle, unread) = input.ok()?;
        if (bundle.is_empty() && unread.is_none()) || bundle.len() > crate::MAX_ITEMS - total {
            return None;
        }
        total += bundle.len();
        let mut members = Vec::with_capacity(bundle.len());
        for der in bundle {
            let position = certificates
                .iter()
                .position(|existing| existing == &der)
                .unwrap_or_else(|| {
                    let position = certificates.len();
                    certificates.push(der);
                    position
                });
            members.push(position as u8);
        }
        file_members.push(members);
        unread_encrypted_safes.push(unread);
    }
    Some(RecordedBundle {
        certificates,
        file_members,
        unread_encrypted_safes,
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn compare_recorded_certificates(
    guard: ds_isolation::VersionedLocalFilesGuard<'_>,
    [earlier, later]: [&[usize]; 2],
    at: [i64; 2],
) -> Option<RecordedComparison> {
    let sizes: Vec<_> = guard.file_sizes().collect();
    check_recorded_pair(&sizes, [earlier, later], |selected| {
        check_certificate_sizes(selected.iter().copied()).is_some()
    })?;
    let mut buffers = recorded_file_buffers(sizes.into_iter())?;
    let lengths = guard.read_into(buffers.iter_mut().map(|buffer| buffer.as_mut_slice()))?;
    let sample = |&index: &usize| &buffers[index][..lengths[index]];
    let decode = |index| {
        crate::decode_comparable_source(sample(index)).map(|certificates| (certificates, None))
    };
    let a = decode_recorded_bundle(earlier.iter().map(decode))?;
    let b = decode_recorded_bundle(later.iter().map(decode))?;
    Some(RecordedComparison {
        comparison: compare_bundles(&a.certificates, &b.certificates, at)?,
        file_members: [a.file_members, b.file_members],
        bundle_pages: None,
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn compare_recorded_pem_pages(
    guard: ds_isolation::VersionedLocalFilesGuard<'_>,
    [earlier, later]: [&[usize]; 2],
    [first_start, second_start]: [u16; 2],
    at: [i64; 2],
) -> Option<RecordedComparison> {
    let sizes: Vec<_> = guard.file_sizes().collect();
    check_recorded_pair(
        &sizes,
        [earlier, later],
        |selected| matches!(selected, [size] if (1..=MAX_PEM_BUNDLE_BYTES as u64).contains(size)),
    )?;
    let [first] = earlier else { return None };
    let [second] = later else { return None };
    let mut buffers = recorded_file_buffers(sizes.into_iter())?;
    let lengths = guard.read_into(buffers.iter_mut().map(|buffer| buffer.as_mut_slice()))?;
    let (first_page, a) = decode_pem_page(&buffers[*first][..lengths[*first]], first_start)?;
    let (second_page, b) = decode_pem_page(&buffers[*second][..lengths[*second]], second_start)?;
    Some(RecordedComparison {
        comparison: compare_bundles_with_limit(
            &a.certificates,
            &b.certificates,
            at,
            crate::MAX_ITEMS * crate::MAX_DER,
        )?,
        file_members: [a.file_members, b.file_members],
        bundle_pages: Some([first_page, second_page]),
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn inspect_synthetic_comparison(
    guard: ds_isolation::LocalFilesGuard<'_>,
    at: [i64; 2],
) -> Option<Comparison> {
    let mut earlier = crate::zeroed_bytes(MAX_BUNDLE + 1).ok()?;
    let mut later = crate::zeroed_bytes(MAX_BUNDLE + 1).ok()?;
    let [a_len, b_len] = guard.read_pair_into([&mut earlier, &mut later])?;
    let earlier_der = crate::decode_comparable_source(&earlier[..a_len]).ok()?;
    let later_der = crate::decode_comparable_source(&later[..b_len]).ok()?;
    compare_bundles(&earlier_der, &later_der, at)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn compare_bundles(
    earlier_der: &[Cow<'_, [u8]>],
    later_der: &[Cow<'_, [u8]>],
    at: [i64; 2],
) -> Option<Comparison> {
    compare_bundles_with_limit(earlier_der, later_der, at, MAX_BUNDLE)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn compare_bundles_with_limit(
    earlier_der: &[Cow<'_, [u8]>],
    later_der: &[Cow<'_, [u8]>],
    [earlier_at, later_at]: [i64; 2],
    max_bytes: usize,
) -> Option<Comparison> {
    let (a, a_parsed) =
        crate::project_bundle_with_limit(earlier_der, earlier_at, max_bytes).ok()?;
    let (b, b_parsed) = crate::project_bundle_with_limit(later_der, later_at, max_bytes).ok()?;

    let matching_keys = a_parsed
        .iter()
        .enumerate()
        .filter(|(index, _)| {
            a.certificates[*index]
                .identical_spki
                .first()
                .is_none_or(|peer| *peer > *index)
        })
        .filter_map(|(index, cert)| {
            b_parsed
                .iter()
                .position(|other| other.public_key().raw == cert.public_key().raw)
                .map(|peer| [index, peer])
        })
        .collect();
    let identical_certificates = earlier_der
        .iter()
        .enumerate()
        .filter_map(|(index, der)| {
            later_der
                .iter()
                .position(|other| other == der)
                .map(|peer| [index, peer])
        })
        .collect();
    Comparison::new(
        X509Snapshot::new(earlier_at, a.certificates)?,
        X509Snapshot::new(later_at, b.certificates)?,
        matching_keys,
        identical_certificates,
    )
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Context {
    schema_version: u8,
    stores: Vec<(u16, u8)>,
    deployments: Vec<(u16, u8)>,
}

pub fn inspect_synthetic_context(
    _guard: &MemoryGuard,
    bytes: &[u8],
    observed: i64,
    context: &[u8],
) -> Result<ValidatedGraph, Refusal> {
    project(bytes, observed, Some(parse_context(context)?))?
        .graph()
        .ok_or(Refusal::InvalidProjection)
}

pub fn inspect_synthetic_context_pipe(
    guard: PipeGuard<'_>,
    observed: i64,
) -> Option<ValidatedGraph> {
    inspect_synthetic_context_snapshot_pipe(guard, observed)?.graph()
}

/// A JSON header line followed by a certificate inventory source.
pub fn inspect_synthetic_context_snapshot_pipe(
    guard: PipeGuard<'_>,
    observed: i64,
) -> Option<X509Snapshot> {
    let message = Zeroizing::new(guard.read(MAX_CONTEXT + 1 + MAX_BUNDLE)?);
    let (header, bytes) = split_context(&message)?;
    let context = parse_context(header).ok()?;
    project(bytes, observed, Some(context)).ok()
}

pub(super) fn split_context(message: &[u8]) -> Option<(&[u8], &[u8])> {
    let boundary = message
        .iter()
        .take(MAX_CONTEXT + 1)
        .position(|&b| b == b'\n')?;
    Some((&message[..boundary], &message[boundary + 1..]))
}

fn parse_context(context: &[u8]) -> Result<CertificateReferences, Refusal> {
    if context.len() > MAX_CONTEXT {
        return Err(Refusal::Size);
    }
    if context.iter().find(|c| !c.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Refusal::Malformed);
    }
    let ctx: Context = serde_json::from_slice(context).map_err(|_| Refusal::Malformed)?;
    let references = CertificateReferences {
        stores: ctx.stores,
        deployments: ctx.deployments,
    };
    if ctx.schema_version != 1 || references.count() == 0 {
        return Err(Refusal::Malformed);
    }
    if references.count() > 64 {
        return Err(Refusal::Size);
    }
    Ok(references)
}

pub(super) fn check_references(
    references: &CertificateReferences,
    certificates: usize,
) -> Result<(), Refusal> {
    references
        .validate(certificates)
        .map_err(|error| match error {
            ReferenceError::Empty => Refusal::Malformed,
            ReferenceError::Limit => Refusal::Size,
            ReferenceError::InvalidPosition => Refusal::InvalidProjection,
            ReferenceError::Duplicate => Refusal::Duplicate,
        })
}

fn project(
    bytes: &[u8],
    observed: i64,
    context: Option<CertificateReferences>,
) -> Result<X509Snapshot, Refusal> {
    let inventory = inspect_input(bytes, observed)?;
    let snapshot = match inventory.unread_encrypted_safes {
        Some(unread_encrypted_safes) => X509Snapshot::new_partial_pkcs12_inventory(
            observed,
            inventory.certificates,
            Pkcs12Coverage::Standalone {
                unread_encrypted_safes,
            },
            None,
        ),
        None => X509Snapshot::new(observed, inventory.certificates),
    }
    .ok_or(Refusal::InvalidProjection)?;
    if let Some(ctx) = context {
        check_references(&ctx, snapshot.certificates().len())?;
        snapshot
            .with_references(ctx.stores, ctx.deployments)
            .ok_or(Refusal::InvalidProjection)
    } else {
        Ok(snapshot)
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod tests {
    use super::*;

    #[test]
    fn recorded_pkcs12_inventory_keeps_unread_files_and_visible_positions() {
        let readable = include_bytes!("../../../fixtures/synthetic-pkcs12-plain-v1.bin");
        let opaque = include_bytes!("../../../fixtures/synthetic-pkcs12-der-v1.bin");
        let at = 1_772_323_200;
        let report = project_recorded_inventory(&[opaque, readable, opaque], at).unwrap();
        assert_eq!(report.certificates.len(), 1);
        assert_eq!(report.file_members, [vec![], vec![0], vec![]]);
        assert_eq!(
            report.unread_encrypted_safes,
            [NonZeroU16::new(1), None, NonZeroU16::new(1)]
        );
        let opaque_only = project_recorded_inventory(&[opaque], at).unwrap();
        assert!(opaque_only.certificates.is_empty());
        assert_eq!(opaque_only.unread_encrypted_safes, [NonZeroU16::new(1)]);
        assert!(project_recorded_inventory(&[opaque, &readable[..32]], at).is_none());
    }
}
