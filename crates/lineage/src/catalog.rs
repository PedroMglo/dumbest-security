//! Pure, bounded catalog queries over an already validated graph.
//! No source reads, data exports or cross-domain lookup.
use ds_domain::{
    formats::FormatEvidence,
    graph::{Node, NodeKind, Observation, ValidatedGraph, ValidationMode},
    identity_lineage::snapshot::VisibleFormatEvidence,
    snapshot::{Profile, DOMAIN},
};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogError {
    InvalidLimit,
    InvalidFilter,
}

#[derive(Clone, Copy, Debug)]
pub struct Filter<'a> {
    pub kind: Option<NodeKind>,
    pub asset_type: Option<&'a str>,
    pub id_prefix: Option<&'a str>,
    /// Exclusive opaque ID cursor; graph order is canonical by node ID.
    pub after_id: Option<&'a str>,
    pub limit: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct Item {
    pub id: String,
    pub kind: NodeKind,
    pub asset_type: Option<String>,
}
#[derive(Clone, Debug, Serialize)]
pub struct Page {
    pub items: Vec<Item>,
    pub next_after_id: Option<String>,
    pub incomplete_source_coverage: bool,
    pub absence_is_not_proof: bool,
}

fn filter_token(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-' | b':')
        })
}

pub fn search(graph: &ValidatedGraph, filter: Filter<'_>) -> Result<Page, CatalogError> {
    search_nodes(graph, filter, |_| true)
}

/// Select occurrences with a recorded inventory profile, including metadata-only files.
pub fn search_profile(
    graph: &ValidatedGraph,
    filter: Filter<'_>,
    profile: Profile,
) -> Result<Page, CatalogError> {
    let matches: BTreeSet<_> = graph
        .graph()
        .observations
        .iter()
        .filter(|observation| Profile::from_observation(observation) == Some(profile))
        .map(|observation| observation.subject_id.as_str())
        .collect();
    search_nodes(graph, filter, |node| {
        node.kind() == NodeKind::Occurrence && matches.contains(node.id())
    })
}

/// Select occurrences that carry the exact typed observation, regardless of
/// the rule version that recorded it. Other observations on those rows remain available.
pub fn search_format_evidence(
    graph: &ValidatedGraph,
    filter: Filter<'_>,
    evidence: FormatEvidence,
) -> Result<Page, CatalogError> {
    if graph.mode() != ValidationMode::Synthetic {
        return Err(CatalogError::InvalidFilter);
    }
    let matches: BTreeSet<_> = format_observations(graph, evidence)
        .map(|obs| obs.subject_id.as_str())
        .collect();
    search_nodes(graph, filter, |node| {
        node.kind() == NodeKind::Occurrence && matches.contains(node.id())
    })
}

/// Select occurrences that carry both labels in the same recorded sample.
pub fn search_format_evidence_pair(
    graph: &ValidatedGraph,
    filter: Filter<'_>,
    first: FormatEvidence,
    second: FormatEvidence,
) -> Result<Page, CatalogError> {
    if graph.mode() != ValidationMode::Synthetic || first == second {
        return Err(CatalogError::InvalidFilter);
    }
    let contexts: BTreeSet<_> = format_observations(graph, first)
        .map(format_observation_context)
        .collect();
    let matches: BTreeSet<_> = format_observations(graph, second)
        .filter(|obs| contexts.contains(&format_observation_context(obs)))
        .map(|obs| obs.subject_id.as_str())
        .collect();
    search_nodes(graph, filter, |node| {
        node.kind() == NodeKind::Occurrence && matches.contains(node.id())
    })
}

fn format_observation_context(observation: &Observation) -> (&str, &str, &str, &str) {
    // Both callers supply observations with a validated, versioned format rule ID.
    let rule = observation.rule_id.as_str();
    let version = rule.rsplit_once('.').map_or(rule, |(version, _)| version);
    (
        observation.subject_id.as_str(),
        observation.scan_run_id.as_str(),
        observation.observed_at.as_str(),
        version,
    )
}

/// Select occurrences with a matching effective declaration from this identity page.
pub fn search_declared_format_evidence(
    graph: &ValidatedGraph,
    filter: Filter<'_>,
    declarations: &VisibleFormatEvidence,
    evidence: FormatEvidence,
) -> Result<Page, CatalogError> {
    if graph.domain() != DOMAIN
        && (graph.mode() != ds_domain::graph::ValidationMode::Catalog
            || declarations.members.values().any(|declaration| {
                declaration.sample.is_some() && declaration.source_verification.is_none()
            }))
    {
        return Err(CatalogError::InvalidFilter);
    }
    search_nodes(graph, filter, |node| {
        node.kind() == NodeKind::Occurrence
            && declarations
                .members
                .get(node.id())
                .is_some_and(|declaration| declaration.records(evidence))
    })
}

pub(crate) fn format_observations(
    graph: &ValidatedGraph,
    evidence: FormatEvidence,
) -> impl Iterator<Item = &Observation> {
    graph
        .graph()
        .observations
        .iter()
        .filter(move |obs| FormatEvidence::from_observation(obs) == Some(evidence))
}

fn search_nodes(
    graph: &ValidatedGraph,
    filter: Filter<'_>,
    include: impl Fn(&Node) -> bool,
) -> Result<Page, CatalogError> {
    if !(1..=1000).contains(&filter.limit) {
        return Err(CatalogError::InvalidLimit);
    }
    if filter.asset_type.is_some_and(|x| !filter_token(x, 64))
        || filter.id_prefix.is_some_and(|x| !filter_token(x, 128))
        || filter.after_id.is_some_and(|x| !filter_token(x, 128))
    {
        return Err(CatalogError::InvalidFilter);
    }
    let mut items = Vec::new();
    let mut more = false;
    for n in &graph.graph().nodes {
        if filter.after_id.is_some_and(|after| n.id() <= after)
            || filter.kind.is_some_and(|k| n.kind() != k)
            || filter.id_prefix.is_some_and(|p| !n.id().starts_with(p))
            || !include(n)
        {
            continue;
        }
        let asset_type = match n {
            Node::Asset { asset_type, .. } => Some(asset_type.as_str()),
            _ => None,
        };
        if filter
            .asset_type
            .is_some_and(|expected| asset_type != Some(expected))
        {
            continue;
        }
        if items.len() == filter.limit {
            more = true;
            break;
        }
        items.push(Item {
            id: n.id().to_owned(),
            kind: n.kind(),
            asset_type: asset_type.map(str::to_owned),
        });
    }
    let next_after_id = if more {
        items.last().map(|x| x.id.clone())
    } else {
        None
    };
    Ok(Page {
        items,
        next_after_id,
        incomplete_source_coverage: graph.has_incomplete_coverage(),
        absence_is_not_proof: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::{
        formats::{
            CredentialPattern, CredentialPatterns, CredentialValueKind, Format, FormatSnapshot,
        },
        graph::{decode, validate, Method},
    };
    const FIXTURE: &[u8] = include_bytes!("../../../fixtures/graph-v1.json");

    #[test]
    fn asset_filter_and_cursor_are_deterministic() {
        let g = decode(FIXTURE, "domain.synthetic", ValidationMode::Synthetic).unwrap();
        let f = Filter {
            kind: Some(NodeKind::Asset),
            asset_type: Some("password"),
            id_prefix: None,
            after_id: None,
            limit: 1,
        };
        let first = search(&g, f).unwrap();
        assert_eq!(first.items[0].id, "asset.a");
        let second = search(
            &g,
            Filter {
                after_id: first.next_after_id.as_deref(),
                ..f
            },
        )
        .unwrap();
        assert_eq!(second.items[0].id, "asset.b");
        assert!(second.next_after_id.is_none());
        assert!(first.incomplete_source_coverage && first.absence_is_not_proof);
    }
    #[test]
    fn no_unbounded_query() {
        let g = decode(FIXTURE, "domain.synthetic", ValidationMode::Synthetic).unwrap();
        assert_eq!(
            search(
                &g,
                Filter {
                    kind: None,
                    asset_type: None,
                    id_prefix: None,
                    after_id: None,
                    limit: 0
                }
            )
            .err(),
            Some(CatalogError::InvalidLimit)
        );
    }

    #[test]
    fn inventory_profile_requires_a_supported_rule_method_and_occurrence() {
        use ds_domain::{coverage::Summary, snapshot::filename_graph};
        let summary = Summary::decode(
            br#"{
                "mode":"metadata_summary","schema_version":2,"profile_registry_version":5,
                "visited":4,"regular_file_visits":4,"unmatched_regular_file_visits":4,
                "unique_candidates":4,"unprofiled_candidates":4,"skipped":{},
                "complete_within_requested_scope":true,"content_examined":false
            }"#,
        )
        .unwrap();
        let at = "2026-03-01T00:00:00Z";
        let mut graph =
            filename_graph(&summary, DOMAIN, at, at, ["unprofiled-file"; 4].into_iter())
                .unwrap()
                .graph()
                .clone();
        graph.observations[0].method = Method::Filename;
        graph.observations[1].rule_id = "profile.v3.unprofiled-file".into();
        graph.observations[2].subject_id = "source.scan".into();
        let graph = validate(graph, DOMAIN, ValidationMode::Catalog).unwrap();
        let filter = Filter {
            kind: None,
            asset_type: None,
            id_prefix: None,
            after_id: None,
            limit: 1,
        };
        let page = search_profile(&graph, filter, Profile::UnprofiledFile).unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].id, "occ.00003");
        assert!(page.next_after_id.is_none());
    }

    #[test]
    fn paired_evidence_never_joins_distinct_format_readings() {
        let literal = CredentialValueKind::Literal.into();
        let cargo = Format::CargoRegistryCredentials;
        let snapshot = FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
            vec![
                (cargo, literal),
                (cargo, CredentialValueKind::Empty.into()),
                (Format::JsonObject, literal),
                (cargo, literal),
                (cargo, literal),
                (cargo, literal),
                (cargo, literal),
            ],
            None,
        )
        .unwrap();
        let mut graph = snapshot.graph().unwrap().graph().clone();
        graph.scan_runs[0].completed_at = Some("2026-03-01T00:00:01Z".into());
        let mut second_run = graph.scan_runs[0].clone();
        second_run.id = "run.separate".into();
        graph.scan_runs.push(second_run);
        for obs in &mut graph.observations {
            if obs.rule_id.ends_with(".credential-value-literal") {
                match obs.subject_id.as_str() {
                    "sample.03" => obs.scan_run_id = "run.separate".into(),
                    "sample.04" => obs.observed_at = "2026-03-01T00:00:01Z".into(),
                    "sample.05" => obs.rule_id = "format.v35.credential-value-literal".into(),
                    _ => {}
                }
            }
        }
        let graph = validate(graph, DOMAIN, ValidationMode::Synthetic).unwrap();
        let filter = Filter {
            kind: None,
            asset_type: None,
            id_prefix: Some("sample."),
            after_id: None,
            limit: 1,
        };
        let cargo = FormatEvidence::Detected(cargo);
        let literal = FormatEvidence::CredentialValue(CredentialValueKind::Literal);
        let first = search_format_evidence_pair(&graph, filter, cargo, literal).unwrap();
        assert_eq!(first.items[0].id, "sample.00");
        assert_eq!(first.next_after_id.as_deref(), Some("sample.00"));
        let last = search_format_evidence_pair(
            &graph,
            Filter {
                after_id: first.next_after_id.as_deref(),
                ..filter
            },
            literal,
            cargo,
        )
        .unwrap();
        assert_eq!(last.items[0].id, "sample.06");
        assert!(last.next_after_id.is_none());
        assert_eq!(
            search_format_evidence_pair(&graph, filter, cargo, cargo).err(),
            Some(CatalogError::InvalidFilter)
        );
    }

    #[test]
    fn format_evidence_filters_before_paging_and_requires_the_recorded_method() {
        let mut bearer = CredentialPatterns::default();
        bearer.insert(CredentialPattern::HttpBearer);
        let snapshot = FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
            vec![(Format::OtherText, Default::default()); 4],
            None,
        )
        .unwrap()
        .with_credential_patterns(vec![bearer, Default::default(), bearer, bearer])
        .unwrap();
        let mut graph = snapshot.graph().unwrap().graph().clone();
        for obs in &mut graph.observations {
            if obs.id == "observation.credential-pattern-http-bearer.03" {
                obs.method = Method::Filename;
            }
        }
        let graph = validate(graph, "domain.synthetic", ValidationMode::Synthetic).unwrap();
        let evidence = FormatEvidence::from_label("credential-pattern-http-bearer").unwrap();
        let filter = Filter {
            kind: None,
            asset_type: None,
            id_prefix: Some("sample."),
            after_id: None,
            limit: 1,
        };
        let first = search_format_evidence(&graph, filter, evidence).unwrap();
        assert_eq!(first.items[0].id, "sample.00");
        assert_eq!(first.next_after_id.as_deref(), Some("sample.00"));
        let last = search_format_evidence(
            &graph,
            Filter {
                after_id: first.next_after_id.as_deref(),
                ..filter
            },
            evidence,
        )
        .unwrap();
        assert_eq!(last.items[0].id, "sample.02");
        assert!(last.next_after_id.is_none());
        assert!(last.incomplete_source_coverage && last.absence_is_not_proof);
    }
}
