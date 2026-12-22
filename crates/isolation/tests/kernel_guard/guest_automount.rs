//! Disposable RAM-only Linux guest. Never mount an autofs target on the host.
use std::{
    ffi::{CStr, CString},
    fs::{self, File},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::process::CommandExt,
    },
    path::Path,
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

const MOUNTPOINT: &str = "/auto";
const TRIGGER: &str = "/auto/synthetic-probe";
const WORKDIR: &str = "/probe-work";
const WORKER: &str = "/kernel-guard";
const CLI: &str = "/dumbest-security";
// Linux UAPI auto_fs.h, _IO(AUTOFS_IOCTL, AUTOFS_IOC_FAIL_CMD).
const AUTOFS_IOC_FAIL: libc::c_ulong = 0x9361;

pub fn run() {
    // SAFETY: both calls read only the current process's kernel identity.
    let disposable_init = unsafe { libc::getpid() == 1 && libc::geteuid() == 0 };
    assert!(disposable_init && fs::metadata("/.ds-isolation-test-guest").is_ok());
    // Change the guest worker's root from the initramfs to an admitted local
    // tmpfs. The guest has neither a host directory nor a backing disk.
    fs::create_dir("/test-root").unwrap();
    mount(c"tmpfs", c"/test-root", c"size=64m,mode=0755");
    fs::create_dir("/test-root/lib64").unwrap();
    for library in fs::read_dir("/lib64").unwrap() {
        let library = library.unwrap();
        fs::copy(
            library.path(),
            Path::new("/test-root/lib64").join(library.file_name()),
        )
        .unwrap();
    }
    fs::copy("/init", format!("/test-root{WORKER}")).unwrap();
    fs::copy(CLI, format!("/test-root{CLI}")).unwrap();
    fs::copy(
        "/.ds-isolation-test-guest",
        "/test-root/.ds-isolation-test-guest",
    )
    .unwrap();
    // SAFETY: the PID 1 and fixture checks restrict chroot to this guest.
    os_check(unsafe { libc::chroot(c"/test-root".as_ptr()) }, "chroot");
    std::env::set_current_dir("/").unwrap();
    for path in ["/proc", "/dev", MOUNTPOINT, WORKDIR] {
        fs::create_dir(path).unwrap();
    }
    mount(c"proc", c"/proc", c"");
    mount(c"devtmpfs", c"/dev", c"");

    let mut pipe = [-1; 2];
    // SAFETY: pipe2 initializes two fresh descriptors on success.
    os_check(
        unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
        "pipe2",
    );
    // SAFETY: take unique ownership of both descriptors created by pipe2.
    let [mut notifications, writer] = pipe.map(|fd| unsafe { File::from_raw_fd(fd) });
    // SAFETY: guest PID 1 may inherit an unset process group from the kernel.
    let group = unsafe {
        let group = libc::getpgrp();
        if group == 0 {
            libc::setsid()
        } else {
            group
        }
    };
    assert!(group > 0);
    let options = CString::new(format!(
        "fd={},pgrp={group},minproto=5,maxproto=5,indirect",
        writer.as_raw_fd()
    ))
    .unwrap();
    mount(c"autofs", c"/auto", &options);
    drop(writer);
    let daemon = File::open(MOUNTPOINT).unwrap();
    let table = fs::read_to_string("/proc/self/mountinfo").unwrap();
    let at_mountpoint: Vec<_> = table
        .lines()
        .filter(|row| row.split_ascii_whitespace().nth(4) == Some(MOUNTPOINT))
        .collect();
    assert_eq!(at_mountpoint.len(), 1);
    assert!(at_mountpoint[0].contains(" - autofs "));

    let guarded = without_notification(WORKER, &["--active-automount"], notifications.as_raw_fd());
    assert!(guarded.status.success(), "{guarded:?}");
    assert!(guarded.stderr.is_empty());
    for path in [MOUNTPOINT, TRIGGER] {
        let scan = without_notification(
            CLI,
            &["scan", "--summary", "--", path],
            notifications.as_raw_fd(),
        );
        assert_eq!(scan.status.code(), Some(2), "{scan:?}");
        let summary = std::str::from_utf8(&scan.stdout).unwrap();
        assert!(summary.contains("\"unique_candidates\":0"));
        assert!(summary.contains("\"content_examined\":false"));
        assert!(summary.contains("\"complete_within_requested_scope\":false"));
        assert!(scan.stderr.is_empty());
    }

    let control = guest_worker(WORKER, &["--guest-automount-control"])
        .spawn()
        .unwrap();
    assert!(notification_ready(notifications.as_raw_fd(), 5_000));
    // Linux x86_64 autofs_v5_packet, naturally aligned to eight bytes.
    let mut packet = [0; 304];
    notifications.read_exact(&mut packet).unwrap();
    let field = |position| u32::from_ne_bytes(packet[position..position + 4].try_into().unwrap());
    assert_eq!(field(0), 5, "autofs protocol");
    assert_eq!(field(4), 3, "missing indirect lookup");
    assert_eq!(field(24), 1000, "guest lookup uid");
    assert_eq!(field(32), control.id(), "guest lookup pid");
    assert_eq!(&packet[44..44 + field(40) as usize], b"synthetic-probe");
    // SAFETY: this is the daemon handle and wait token from this guest mount.
    os_check(
        unsafe {
            libc::ioctl(
                daemon.as_raw_fd(),
                AUTOFS_IOC_FAIL,
                libc::c_ulong::from(field(8)),
            )
        },
        "complete synthetic lookup",
    );
    let result = control.wait_with_output().unwrap();
    assert!(result.status.success(), "{result:?}");
    println!("Uncovered autofs: guard and scanner refused without notification; control triggered protocol 5");
    io::stdout().flush().unwrap();
    // SAFETY: PID 1 in the booted test fixture. Powers off only the RAM guest.
    os_check(
        unsafe { libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF) },
        "guest poweroff",
    );
}

pub fn lookup_control() {
    // SAFETY: both calls read only the current process's kernel identity.
    assert!(unsafe { libc::getppid() == 1 && libc::geteuid() == 1000 });
    assert!(fs::metadata("/.ds-isolation-test-guest").is_ok());
    let error = File::open(TRIGGER).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ENOENT));
}

fn mount(kind: &CStr, target: &CStr, options: &CStr) {
    // SAFETY: the strings remain live through the mount syscall in the guest.
    os_check(
        unsafe {
            libc::mount(
                kind.as_ptr(),
                target.as_ptr(),
                kind.as_ptr(),
                0,
                options.as_ptr().cast(),
            )
        },
        target.to_str().unwrap(),
    );
}

fn os_check(result: libc::c_int, action: &str) {
    assert_eq!(result, 0, "{action}: {}", io::Error::last_os_error());
}

fn guest_worker(path: &str, arguments: &[&str]) -> Command {
    let mut command = Command::new(path);
    command
        .env_clear()
        .current_dir(WORKDIR)
        .args(arguments)
        .uid(1000)
        .gid(1000)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: setsid is async-signal-safe and removes the worker from the daemon group.
    unsafe {
        command.pre_exec(|| {
            (libc::setsid() >= 0)
                .then_some(())
                .ok_or_else(io::Error::last_os_error)
        });
    }
    command
}

fn notification_ready(fd: RawFd, timeout_ms: i32) -> bool {
    let mut probe = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll writes only to the initialized poll record.
    let result = unsafe { libc::poll(&mut probe, 1, timeout_ms) };
    assert!(
        result >= 0,
        "autofs pipe poll: {}",
        io::Error::last_os_error()
    );
    assert!(result == 0 || probe.revents == libc::POLLIN);
    result != 0
}

fn without_notification(path: &str, args: &[&str], fd: RawFd) -> Output {
    let mut child = guest_worker(path, args).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(
            !notification_ready(fd, 10),
            "protected worker activated autofs"
        );
        if child.try_wait().unwrap().is_some() {
            assert!(
                !notification_ready(fd, 0),
                "protected worker activated autofs"
            );
            return child.wait_with_output().unwrap();
        }
        assert!(Instant::now() < deadline, "protected worker timed out");
    }
}
