//! Local typed coverage and synthetic scan persistence. This executable is never
//! linked into discovery. No DSN, DNS, password, file import or TCP mode.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod worker;

fn main() -> std::process::ExitCode {
    std::panic::set_hook(Box::new(|_| {}));
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if let Some(result) = worker::run() {
        use std::io::Write;
        if writeln!(std::io::stdout().lock(), "{result}").is_ok() {
            return std::process::ExitCode::SUCCESS;
        }
    }
    eprintln!(r#"{{"error":"storage_refused"}}"#);
    std::process::ExitCode::FAILURE
}
