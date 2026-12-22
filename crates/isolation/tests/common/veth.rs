//! Virtual links owned by already verified disposable network namespaces.
use crate::loopback::Loopback;
use std::{
    env, fs, io,
    os::unix::{fs::MetadataExt, process::CommandExt},
    path::Path,
    process::{Child, Command, Output},
};

pub fn require_driver() {
    assert!(
        Path::new("/sys/module/veth").is_dir(),
        "load veth before running the isolated private-route fixture"
    );
}

pub fn peer_command(network: &Loopback, mode: &str) -> Command {
    let mut command = namespaced_child(network, "/usr/bin/unshare", true);
    command
        .args(["--net", "--keep-caps"])
        .arg(env::current_exe().unwrap())
        .args([mode, &namespace_id().to_string()]);
    command
}

pub fn enable_peer(network: &Loopback) {
    network.assert_current();
    // Namespace transfer needs the fixture's /proc/PID/ns/net. The peer
    // supervisor holds synthetic data and separate workers handle all input.
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) }, 0);
}

pub fn link(network: &Loopback, local: &str, remote: &str, peer: &Child) {
    let pid = peer.id().to_string();
    let other = fs::metadata(format!("/proc/{pid}/ns/net")).unwrap().ino();
    assert_ne!(other, namespace_id());
    run(namespaced_child(network, "/usr/bin/ip", true).args([
        "link", "add", local, "type", "veth", "peer", "name", remote, "netns", &pid,
    ]));
}

pub fn ip(network: &Loopback, args: &[&str]) -> Output {
    run(namespaced_child(network, "/usr/bin/ip", false).args(args))
}

pub fn address(network: &Loopback, interface: &str, subnet: &str) {
    ip(network, &["address", "add", subnet, "dev", interface]);
    ip(network, &["link", "set", "dev", interface, "up"]);
}

fn namespace_id() -> u64 {
    fs::metadata("/proc/self/ns/net").unwrap().ino()
}

fn run(command: &mut Command) -> Output {
    let result = command.output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    result
}

fn namespaced_child(network: &Loopback, binary: &str, sys_admin: bool) -> Command {
    network.assert_current();
    let mut command = Command::new(binary);
    command.env_clear();
    // SAFETY: the pre-exec hook invokes only prctl in the verified test
    // namespace. The unprivileged data workers never use this helper.
    unsafe {
        command.pre_exec(move || {
            const CAP_NET_ADMIN: libc::c_ulong = 12;
            const CAP_SYS_ADMIN: libc::c_ulong = 21;
            let raise = |cap: libc::c_ulong| {
                if libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_RAISE, cap, 0, 0) == 0 {
                    Ok(())
                } else {
                    Err(io::Error::last_os_error())
                }
            };
            raise(CAP_NET_ADMIN)?;
            if sys_admin {
                raise(CAP_SYS_ADMIN)?;
            }
            Ok(())
        });
    }
    command
}
