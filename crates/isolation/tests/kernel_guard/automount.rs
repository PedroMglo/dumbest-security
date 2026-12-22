use ds_isolation::{MountPolicy, OfflineGuard};
use std::{
    io::ErrorKind,
    os::unix::process::ExitStatusExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub fn check_live() {
    for mode in ["--trap-open-control", "--trap-stat-control"] {
        let output = Command::new(std::env::current_exe().unwrap())
            .env_clear()
            .arg(mode)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(
            output.status.signal(),
            Some(libc::SIGSYS),
            "{mode}: {output:?}"
        );
        assert!(output.stdout.is_empty() && output.stderr.is_empty());
    }

    let guard = OfflineGuard::enter().unwrap();
    let table = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let root = table
        .lines()
        .find(|row| row.split_ascii_whitespace().nth(4) == Some("/"))
        .unwrap();
    let mut automounts = Vec::new();
    for row in table.lines() {
        let (mount, filesystem) = row.split_once(" - ").unwrap();
        if filesystem.split_ascii_whitespace().next() != Some("autofs") {
            continue;
        }
        let path = mount.split_ascii_whitespace().nth(4).unwrap();
        if path.contains('\\') {
            continue;
        }
        let path = PathBuf::from(path);
        // An ancestor or stacked mount could also explain a live denial.
        // Check the autofs row on its own in addition to the live policy.
        let policy = MountPolicy::parse(&format!("{root}\n{row}")).unwrap();
        assert!(policy.permits(Path::new("/")));
        assert!(!policy.permits(&path));
        assert!(!policy.permits(&path.join("synthetic-probe")));
        automounts.push(path);
    }
    assert!(!automounts.is_empty(), "no active unescaped autofs mount");

    trap_path_lookups();
    for path in &automounts {
        for target in [path.clone(), path.join("synthetic-probe")] {
            assert!(!guard.mounts().permits(&target));
            assert!(guard
                .target(&target)
                .is_err_and(|error| error.kind() == ErrorKind::PermissionDenied));
            assert!(guard
                .private_directory(&target)
                .is_err_and(|error| error.kind() == ErrorKind::PermissionDenied));
        }
    }
    println!(
        "active autofs mounts refused without a path lookup: {}",
        automounts.len()
    );
}

pub fn trap_control(metadata: bool) {
    let path = std::env::current_dir().unwrap();
    let guard = OfflineGuard::enter().unwrap();
    assert!(guard.mounts().permits(&path));
    trap_path_lookups();
    if metadata {
        let _ = std::fs::symlink_metadata(path);
    } else {
        let _ = guard.target(&path);
    }
    panic!("the path lookup did not trigger the test filter");
}

fn trap_path_lookups() {
    const LOAD_SYSCALL: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
    const MATCH: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
    const RETURN: u16 = (libc::BPF_RET | libc::BPF_K) as u16;
    let instruction = |code, jf, k| libc::sock_filter { code, jt: 0, jf, k };
    // The syscall number is the first u32 of Linux's seccomp_data.
    let mut filter = vec![instruction(LOAD_SYSCALL, 0, 0)];
    for syscall in [
        libc::SYS_open,
        libc::SYS_openat,
        libc::SYS_openat2,
        libc::SYS_stat,
        libc::SYS_lstat,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_access,
        libc::SYS_faccessat,
        libc::SYS_faccessat2,
        libc::SYS_readlink,
        libc::SYS_readlinkat,
    ] {
        filter.push(instruction(MATCH, 1, syscall as u32));
        filter.push(instruction(RETURN, 0, libc::SECCOMP_RET_TRAP));
    }
    filter.push(instruction(RETURN, 0, libc::SECCOMP_RET_ALLOW));
    let program = libc::sock_fprog {
        len: filter.len().try_into().unwrap(),
        filter: filter.as_mut_ptr(),
    };
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: this standalone worker has already set no_new_privs. The kernel
    // copies the BPF program while both its header and backing array are live.
    unsafe {
        assert_eq!(libc::setrlimit(libc::RLIMIT_CORE, &limit), 0);
        assert_eq!(
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                0u32,
                &program
            ),
            0
        );
    }
}
