#![forbid(unsafe_code)]

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod paint;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod window;

fn main() -> std::process::ExitCode {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if window::run().is_some() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("Desktop unavailable. Use a supported snapshot or demo mode in a trusted local Wayland session. See --help.");
    std::process::ExitCode::FAILURE
}
