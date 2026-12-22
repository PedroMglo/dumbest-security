#![forbid(unsafe_code)]
//! Common PostgreSQL session parameters and experimental transport validation.

#[cfg(feature = "private-tcp-preview")]
pub mod private_frame;
#[cfg(feature = "private-tls-synthetic")]
pub mod private_tls;

pub fn session_config(database: &str) -> Option<tokio_postgres::Config> {
    if database.is_empty()
        || database.len() > 63
        || !database
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
    {
        return None;
    }
    let mut config = tokio_postgres::Config::new();
    config
        .user("ds_coverage")
        .dbname(database)
        .options("-c search_path=pg_catalog -c statement_timeout=3000 -c lock_timeout=1500");
    Some(config)
}
