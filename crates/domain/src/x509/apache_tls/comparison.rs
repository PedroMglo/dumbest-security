//! Compare the verified leaves of two explicitly selected Apache declarations.
pub mod storage;

use super::{valid_declaration, Report as ServerReport, Review};
use crate::{
    wire::{self, Object},
    x509::{
        comparison::{Comparison as Certificates, MAX_BYTES as MAX_CERTIFICATES_BYTES},
        tls_configuration::key_declaration_changes,
        TlsKeyDeclarationChange,
    },
    RunId,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub use crate::x509::comparison::LeafMatch;

pub const MAX_BYTES: usize = MAX_CERTIFICATES_BYTES + 2 * super::MAX_BYTES + 128;
pub const MAX_REQUEST_BYTES: usize = 512;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    #[serde(deserialize_with = "read_id", serialize_with = "write_id")]
    pub configuration: RunId,
    #[serde(deserialize_with = "read_id", serialize_with = "write_id")]
    pub proof: RunId,
    pub declaration: u16,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    schema_version: u8,
    #[serde(deserialize_with = "read_id", serialize_with = "write_id")]
    pub certificates: RunId,
    #[serde(deserialize_with = "wire::record")]
    pub earlier: Endpoint,
    #[serde(deserialize_with = "wire::record")]
    pub later: Endpoint,
}

fn read_id<'de, D: Deserializer<'de>>(d: D) -> Result<RunId, D::Error> {
    let id = String::deserialize(d)?;
    RunId::parse(&id).ok_or_else(|| serde::de::Error::custom("invalid run ID"))
}

fn write_id<S: Serializer>(id: &RunId, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(id.as_str())
}

impl Request {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let Object(request): Object<Self> = serde_json::from_slice(bytes).ok()?;
        request.valid().then_some(request)
    }

    fn valid(&self) -> bool {
        self.schema_version == 1
            && self.earlier.configuration != self.later.configuration
            && self.earlier.proof != self.later.proof
            && valid_declaration(self.earlier.declaration)
            && valid_declaration(self.later.declaration)
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    certificates: Certificates,
    #[serde(deserialize_with = "wire::record")]
    earlier: Review,
    #[serde(deserialize_with = "wire::record")]
    later: Review,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub earlier: ServerReport<'a>,
    pub later: ServerReport<'a>,
    pub leaf_match: LeafMatch,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub key_declaration_changes: Vec<TlsKeyDeclarationChange>,
}

impl Comparison {
    pub fn new(certificates: Certificates, earlier: Review, later: Review) -> Option<Self> {
        let comparison = Self {
            schema_version: 1,
            certificates,
            earlier,
            later,
        };
        comparison.report()?;
        Some(comparison)
    }

    pub fn from_records(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let mut records = bytes.splitn(3, |&byte| byte == b'\n');
        Self::new(
            Certificates::decode(records.next()?)?,
            Review::decode(records.next()?)?,
            Review::decode(records.next()?)?,
        )
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(comparison): Object<Self> = serde_json::from_slice(bytes).ok()?;
        comparison.report()?;
        Some(comparison)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.report()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    pub fn report(&self) -> Option<Report<'_>> {
        if self.schema_version != 1 {
            return None;
        }
        let earlier = self.earlier.report()?;
        let later = self.later.report()?;
        let leaf_match = self.certificates.recorded_leaf_match(
            [&self.earlier.proof, &self.later.proof],
            [
                *earlier.verified_path.path.first()?,
                *later.verified_path.path.first()?,
            ],
        )?;
        let key_declaration_changes = key_declaration_changes(
            (&earlier.declared_key_files, earlier.certificate_ordinal),
            (&later.declared_key_files, later.certificate_ordinal),
        );
        Some(Report {
            earlier,
            later,
            leaf_match,
            key_declaration_changes,
        })
    }
}
