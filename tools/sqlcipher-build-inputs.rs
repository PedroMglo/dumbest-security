//! Reviewed native source identities for the SQLCipher preview.
pub const SOURCE_NAME: &str = "sqlcipher-src";
pub const SOURCE_VERSION: &str = "421.0.0+sqlcipher-4.21.0-sqlite-3.54.1-libtomcrypt-1.18.2";
pub const SOURCE_PACKAGE: &str =
    "sqlcipher-src-421.0.0+sqlcipher-4.21.0-sqlite-3.54.1-libtomcrypt-1.18.2";
pub const AMALGAMATION: &str = "sqlcipher.c";
pub const UPSTREAM_C: &str = "db565bf8e296879ea1056b77e2ea57a36c3272c0c17f93bbc893614628984c7b";
pub const HEADER: &str = "e36eb6ed4de77e56a633866a8f84ed339785662d0cf79cf099f420b638bf28ec";
pub const SOURCE_ID: &str =
    "2026-10-16 14:45:20 555e07ef33f69a0957d24d8e555b702464a131d6f1607f4c3c1e4551e8e6alt1";
pub const PROFILE: &[u8] = include_bytes!("sqlcipher-build-inputs.rs");
