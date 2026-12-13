//! Inspect only recorded structural membership. An observed path, a similar
//! label, a copy assertion or a reuse edge cannot resolve an unknown version.
use ds_domain::graph::{Node, ValidatedGraph};
use serde::Serialize;

#[derive(Serialize)]
pub struct Membership<'a> {
    pub occurrence: &'a str,
    pub source: &'a str,
    pub version: Option<&'a str>,
    pub asset: Option<&'a str>,
    pub ordinal: Option<u64>,
    pub same_version: Vec<&'a str>,
    pub truncated: bool,
    pub incomplete_source_coverage: bool,
    pub requires_identity_review: bool,
}

pub fn inspect<'a>(g: &'a ValidatedGraph, id: &str) -> Option<Membership<'a>> {
    let Node::Occurrence {
        id,
        source_id,
        version_id,
        ..
    } = g.node(id)?
    else {
        return None;
    };
    let mut out = Membership {
        occurrence: id,
        source: source_id,
        version: version_id.as_deref(),
        asset: None,
        ordinal: None,
        same_version: Vec::new(),
        truncated: false,
        incomplete_source_coverage: g.has_incomplete_coverage(),
        requires_identity_review: version_id.is_none(),
    };
    if let Some(version) = version_id {
        let Node::Version {
            asset_id, ordinal, ..
        } = g.node(version)?
        else {
            return None;
        };
        out.asset = Some(asset_id);
        out.ordinal = Some(*ordinal);
        for n in &g.graph().nodes {
            if let Node::Occurrence {
                id: other,
                version_id: Some(v),
                ..
            } = n
            {
                if other == id || v != version {
                    continue;
                }
                if out.same_version.len() == 100 {
                    out.truncated = true;
                    break;
                }
                out.same_version.push(other);
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::graph::{decode, validate, ValidationMode};
    #[test]
    fn unknown_occurrences_never_group_by_absence_or_by_reuse() {
        let g = decode(
            include_bytes!("../../../fixtures/graph-v1.json"),
            "domain.synthetic",
            ValidationMode::Synthetic,
        )
        .unwrap();
        let membership = inspect(&g, "occ.copy").unwrap();
        assert_eq!(membership.asset, Some("asset.a"));
        assert_eq!(membership.version, Some("v.a1"));
        assert_eq!(membership.same_version.len(), 1);
        assert!(inspect(&g, "asset.b").is_none());
        let mut raw = g.graph().clone();
        for i in 0..2 {
            raw.nodes.push(Node::Occurrence {
                id: format!("unresolved.{i}"),
                source_id: "source.local".into(),
                locator_id: format!("place.{i}"),
                version_id: None,
            });
        }
        let g = validate(raw, g.domain(), g.mode()).unwrap();
        let m = inspect(&g, "unresolved.0").unwrap();
        assert!(m.requires_identity_review && m.asset.is_none() && m.same_version.is_empty());
    }
}
