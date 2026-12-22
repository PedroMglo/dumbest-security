//! Resolve a GnuPG ownertrust export within one sealed public-key selection.
use super::{binding, read_capture, Capture, MAX_INPUT};
use data_encoding::HEXLOWER_PERMISSIVE;
use ds_domain::openpgp::{
    gnupg::ownertrust::{
        comparison::Comparison, Assignment, Coverage, Level, Review, MAX_EXPORT_BYTES, MAX_RECORDS,
    },
    Role,
};
use ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

const MAX_LINE_BYTES: usize = 512;
const DISABLED: u8 = 0x80;

pub fn inspect(guard: LocalFilesGuard<'_>, observed_at: &str) -> Option<Review> {
    inspect_pair(observed_at, |buffers| guard.read_pair_into(buffers))
}

pub fn inspect_recorded(guard: VersionedLocalFilesGuard<'_>, observed_at: &str) -> Option<Review> {
    inspect_pair(observed_at, |buffers| {
        guard.read_into(buffers.into_iter())?.try_into().ok()
    })
}

pub fn compare(
    guard: LocalFilesGuard<'_>,
    selected: [[usize; 2]; 2],
    dates: [&str; 3],
) -> Option<Comparison> {
    compare_selection(guard.file_count(), selected, dates, |buffers| {
        Some(
            guard
                .read_located_into(buffers.iter_mut().map(|buffer| buffer.as_mut_slice()))?
                .into_iter()
                .map(|(_, length)| length)
                .collect(),
        )
    })
}

pub fn compare_recorded(
    guard: VersionedLocalFilesGuard<'_>,
    selected: [[usize; 2]; 2],
    dates: [&str; 3],
) -> Option<Comparison> {
    compare_selection(guard.file_count(), selected, dates, |buffers| {
        guard.read_into(buffers.iter_mut().map(|buffer| buffer.as_mut_slice()))
    })
}

fn compare_selection(
    count: usize,
    selected: [[usize; 2]; 2],
    [earlier_at, later_at, compared_at]: [&str; 3],
    read: impl FnOnce(&mut [Zeroizing<Vec<u8>>]) -> Option<Vec<usize>>,
) -> Option<Comparison> {
    ds_domain::graph::capture_order(earlier_at, later_at, compared_at)?;
    let indices = selected.iter().flatten().copied().collect::<BTreeSet<_>>();
    if !(2..=4).contains(&count)
        || !indices.into_iter().eq(0..count)
        || selected.iter().any(|[key, export]| key == export)
    {
        return None;
    }
    let mut limits = vec![MAX_INPUT; count];
    for [_, export] in selected {
        limits[export] = MAX_EXPORT_BYTES;
    }
    let mut buffers: Vec<_> = limits
        .into_iter()
        .map(|limit| Zeroizing::new(vec![0; limit + 1]))
        .collect();
    let lengths = read(&mut buffers)?;
    let source = |index: usize| buffers.get(index)?.get(..*lengths.get(index)?);
    let [[earlier_key, earlier_export], [later_key, later_export]] = selected;
    let earlier = read_capture(source(earlier_key)?, earlier_at)?;
    let later = read_capture(source(later_key)?, later_at)?;
    let matches = earlier.inventory.index.matches(&later.inventory.index);
    Comparison::new(
        project_capture(earlier, source(earlier_export)?, earlier_at)?,
        project_capture(later, source(later_export)?, later_at)?,
        compared_at,
        matches,
    )
}

fn inspect_pair(
    observed_at: &str,
    read: impl FnOnce([&mut [u8]; 2]) -> Option<[usize; 2]>,
) -> Option<Review> {
    let mut keys = Zeroizing::new(vec![0; MAX_INPUT + 1]);
    let mut ownertrust = Zeroizing::new(vec![0; MAX_EXPORT_BYTES + 1]);
    let [key_bytes, trust_bytes] = read([&mut keys, &mut ownertrust])?;
    project(
        keys.get(..key_bytes)?,
        ownertrust.get(..trust_bytes)?,
        observed_at,
    )
}

fn project(keys: &[u8], ownertrust: &[u8], observed_at: &str) -> Option<Review> {
    let capture = read_capture(keys, observed_at)?;
    project_capture(capture, ownertrust, observed_at)
}

fn project_capture(capture: Capture, ownertrust: &[u8], observed_at: &str) -> Option<Review> {
    let primary_groups: BTreeSet<_> = capture
        .inventory
        .entries
        .iter()
        .filter(|entry| entry.role == Role::Primary && entry.version == 4)
        .map(|entry| entry.key)
        .collect();
    // Keep fingerprints in the confined worker. The portable result carries key groups only.
    let mut selected = Zeroizing::new(Vec::<[u8; 21]>::with_capacity(primary_groups.len()));
    for (body, key) in capture.inventory.index.records() {
        if primary_groups.contains(&key) {
            let fingerprint = binding::v4_fingerprint(body)?;
            let mut item = [key; 21];
            item[..20].copy_from_slice(&fingerprint);
            selected.push(item);
        }
    }
    let (assignments, coverage) = match_export(ownertrust, &selected)?;
    Review::new(capture.into_snapshot(observed_at)?, assignments, coverage)
}

fn match_export(bytes: &[u8], selected: &[[u8; 21]]) -> Option<(Vec<Assignment>, Coverage)> {
    if bytes.is_empty() || bytes.len() > MAX_EXPORT_BYTES {
        return None;
    }
    let mut seen = Zeroizing::new(Vec::<[u8; 20]>::new());
    let mut assignments = Vec::new();
    let mut coverage = Coverage::default();
    for line in std::str::from_utf8(bytes).ok()?.lines() {
        if line.len() > MAX_LINE_BYTES || !line.bytes().all(|byte| matches!(byte, b' '..=b'~')) {
            return None;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if seen.len() == MAX_RECORDS {
            return None;
        }
        let (fingerprint, raw) = line.strip_suffix(':')?.split_once(':')?;
        if fingerprint.len() != 40
            || raw.is_empty()
            || raw.len() > 3
            || !raw.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        let mut decoded = Zeroizing::new([0; 20]);
        HEXLOWER_PERMISSIVE
            .decode_mut(fingerprint.as_bytes(), &mut *decoded)
            .ok()?;
        if seen.contains(&decoded) {
            return None;
        }
        let record = u16::try_from(seen.len()).ok()?;
        seen.push(*decoded);
        let raw: u8 = raw.parse().ok()?;
        let level = match raw & !DISABLED {
            2 => Level::Undefined,
            3 => Level::Never,
            4 => Level::Marginal,
            5 => Level::Full,
            6 => Level::Ultimate,
            _ => {
                coverage.unsupported_records += 1;
                continue;
            }
        };
        let mut matches = selected.iter().filter(|item| item[..20] == decoded[..]);
        match (matches.next(), matches.next()) {
            (Some(item), None) => assignments.push(Assignment {
                record,
                key: item[20],
                level,
                disabled: raw & DISABLED != 0,
            }),
            (Some(_), Some(_)) => coverage.ambiguous_records += 1,
            _ => coverage.unmatched_records += 1,
        }
    }
    Some((assignments, coverage))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEYBOX: &[u8] = include_bytes!("../../../../fixtures/openpgp-rsa-binding-v4.kbx");
    const EXPORT: &[u8] = include_bytes!("../../../../fixtures/gnupg-ownertrust-v1.txt");

    #[test]
    fn resolves_only_a_selected_primary_and_preserves_the_disabled_flag() {
        let review = project(KEYBOX, EXPORT, "2099-06-03T00:00:00Z").unwrap();
        let report = review.report().unwrap();
        assert_eq!(report.assignments.len(), 1);
        let declaration = &report.assignments[0];
        assert_eq!(declaration.key, "key.00");
        assert_eq!(declaration.primary_packet, "entry.00");
        assert_eq!(declaration.level, Level::Ultimate);
        assert!(declaration.disabled);
        assert_eq!(report.primary_keys_with_supported_fingerprints, 1);
        assert_eq!(report.coverage.unmatched_records, 2);
        assert_eq!(report.coverage.unsupported_records, 1);
        assert_eq!(report.coverage.ambiguous_records, 0);

        let bytes = review.encode().unwrap();
        let wire = std::str::from_utf8(&bytes).unwrap().to_ascii_lowercase();
        for line in std::str::from_utf8(EXPORT).unwrap().lines().skip(1) {
            let fingerprint = line.split_once(':').unwrap().0.to_ascii_lowercase();
            assert!(!wire.contains(&fingerprint));
        }
        let graph = Review::decode(&bytes).unwrap().graph().unwrap();
        let reference = graph
            .graph()
            .relationships
            .iter()
            .find(|edge| edge.id == "reference.ownertrust.000")
            .unwrap();
        assert_eq!(reference.to_id, "entry.00");
        assert_eq!(reference.confidence, ds_domain::graph::Confidence::Declared);
        assert!(graph
            .graph()
            .relationships
            .iter()
            .any(|edge| edge.id == "binding.01"));
    }

    #[test]
    fn compares_reordered_public_bodies_and_leaves_similar_keys_separate() {
        // Tiny synthetic MPI records have the same algorithm and creation time.
        let body = |tail| [4, 0x65, 0x53, 0xf1, 0, 1, 0, 16, 0x99, tail, 0, 2, 3];
        let [shared, earlier_only, later_only] = [body(0x33), body(0x35), body(0x37)];
        let keyring = |bodies: [[u8; 13]; 2]| {
            bodies
                .into_iter()
                .flat_map(|body| [0xc6, 13].into_iter().chain(body))
                .collect::<Vec<_>>()
        };
        let export = |keys: [([u8; 13], u8); 2]| {
            keys.into_iter()
                .map(|(body, level)| {
                    let fingerprint = binding::v4_fingerprint(&body).unwrap();
                    format!(
                        "{}:{level}:\n",
                        data_encoding::HEXUPPER.encode(&fingerprint)
                    )
                })
                .collect::<String>()
                .into_bytes()
        };
        let sources = [
            keyring([shared, earlier_only]),
            export([(shared, 134), (earlier_only, 4)]),
            keyring([later_only, shared]),
            export([(later_only, 4), (shared, 5)]),
        ];
        let comparison = compare_selection(
            4,
            [[0, 1], [2, 3]],
            [
                "2099-06-03T00:00:00Z",
                "2099-06-04T00:00:00Z",
                "2099-06-05T00:00:00Z",
            ],
            |buffers| {
                Some(
                    buffers
                        .iter_mut()
                        .zip(&sources)
                        .map(|(buffer, source)| {
                            buffer[..source.len()].copy_from_slice(source);
                            source.len()
                        })
                        .collect(),
                )
            },
        )
        .unwrap();
        let report = serde_json::to_value(comparison.report().unwrap()).unwrap();
        assert_eq!(report["changes"][0]["outcome"], "changed");
        assert_eq!(report["changes"][0]["later"]["primary_packet"], "entry.03");
        assert_eq!(report["changes"][1]["outcome"], "earlier_primary_only");
        assert_eq!(report["changes"][2]["outcome"], "later_primary_only");
        let wire = String::from_utf8(comparison.encode().unwrap()).unwrap();
        for body in [shared, earlier_only, later_only] {
            let fingerprint =
                data_encoding::HEXUPPER.encode(&binding::v4_fingerprint(&body).unwrap());
            assert!(!wire.contains(&fingerprint));
        }
    }

    #[test]
    fn rejects_bad_and_duplicate_rows_and_counts_ambiguous_fingerprints() {
        let fingerprint = [0xab; 20];
        let fingerprint_text = data_encoding::HEXUPPER.encode(&fingerprint);
        let mut selected = [[0xab; 21]; 2];
        selected[0][20] = 0;
        selected[1][20] = 1;
        let input = format!("{fingerprint_text}:4:\r\n");
        let (assignments, coverage) = match_export(input.as_bytes(), &selected).unwrap();
        assert!(assignments.is_empty());
        assert_eq!(coverage.ambiguous_records, 1);
        let duplicated = format!("{input}{}:4:\n", fingerprint_text.to_ascii_lowercase());
        assert!(match_export(duplicated.as_bytes(), &selected).is_none());
        for input in [
            format!("{fingerprint_text}:4"),
            format!("{fingerprint_text}:4:unexpected"),
            format!("{fingerprint_text}:+4:"),
            format!("{fingerprint_text}:256:"),
            format!("{}:4:", &fingerprint_text[..38]),
            format!("#{}", "a".repeat(MAX_LINE_BYTES)),
        ] {
            assert!(match_export(input.as_bytes(), &selected).is_none());
        }
        let mut limit = String::new();
        for record in 0..MAX_RECORDS {
            limit.push_str(&format!("{record:040X}:5:\n"));
        }
        assert_eq!(
            match_export(limit.as_bytes(), &[])
                .unwrap()
                .1
                .unmatched_records,
            256
        );
        limit.push_str(input.as_str());
        assert!(match_export(limit.as_bytes(), &[]).is_none());
    }
}
