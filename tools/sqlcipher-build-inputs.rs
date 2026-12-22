//! Pinned source identities for the supported SQLCipher build correction.
pub const PACKAGE: &str = "libsqlite3-sys-0.38.2";
pub const UPSTREAM_C: &str = "ea0bf0b08f688ca5d9312b2e33e7f81b3f4ae54b5016fb062ae1f2632a30a1b9";
pub const HEADER: &str = "91190701218669c31d2f56835c98882074ad051f2d38afee9f5b9c35d8406149";
pub const CORRECTED_C: &str = "6b62cb4bc2a72e08ea957d3c144d83530a2ae729b995a6c2c8bb87c6a77b758b";
pub const MARKER: &str = "DUMBEST_SECURITY_WIDE_CIPHER_OFFSETS_V1";
pub const PATCH: &[u8] = include_bytes!("sqlcipher-4.14.0-integrity-offset.patch");
