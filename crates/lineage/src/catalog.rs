//! Pure, bounded catalog queries over an already validated graph.
//! No source reads, data exports or cross-domain lookup.
use ds_domain::graph::{Node, NodeKind, ValidatedGraph};
use serde::Serialize;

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
    use ds_domain::graph::{decode, ValidationMode};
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
}
