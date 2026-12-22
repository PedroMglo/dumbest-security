//! Isolated typed persistence over a checked Unix socket or an explicitly
//! enabled private TCP preview. Discovery runs in separate executables.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod coverage_rows;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod database_policy;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod worker;

fn main() -> std::process::ExitCode {
    std::panic::set_hook(Box::new(|_| {}));
    #[cfg(all(
        feature = "private-tcp-preview",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    if let Some(ok) = worker::private::dispatch() {
        return if ok {
            std::process::ExitCode::SUCCESS
        } else {
            refused()
        };
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if let Some(result) = worker::run() {
        use std::io::Write;
        if writeln!(std::io::stdout().lock(), "{result}").is_ok() {
            return std::process::ExitCode::SUCCESS;
        }
    }
    refused()
}

fn refused() -> std::process::ExitCode {
    eprintln!(r#"{{"error":"storage_refused"}}"#);
    std::process::ExitCode::FAILURE
}
