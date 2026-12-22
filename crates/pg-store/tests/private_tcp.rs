//! Live TLS and typed coverage I/O over the sealed experimental TCP socket.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "common/apache_auth_source.rs"]
mod apache_auth_source;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../../storage/tests/common/mod.rs"]
#[expect(
    dead_code,
    reason = "This harness provisions TLS between initdb and pg_ctl"
)]
mod cluster;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../src/coverage_rows.rs"]
mod coverage_rows;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../src/database_policy.rs"]
mod database_policy;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "common/java_tls_replay.rs"]
mod java_tls_replay;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[allow(dead_code)] // The private transport exercises one archived comparison.
#[path = "../../storage/tests/common/java_tls_workload_archive.rs"]
mod java_tls_workload_contract;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod live;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../../isolation/tests/common/loopback.rs"]
mod loopback;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[allow(dead_code)] // The private transport exercises one archived comparison.
#[path = "../../storage/tests/common/pip_tls_workload_archive.rs"]
mod pip_tls_workload_contract;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../../storage/tests/common/projection.rs"]
mod projection_contract;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../../isolation/tests/common/veth.rs"]
mod veth;

fn main() {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    live::main();
}
