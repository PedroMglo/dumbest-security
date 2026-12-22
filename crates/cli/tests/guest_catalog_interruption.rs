//! Runs only as PID 1 in the offline virtual disk fixture.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod guest {
    use std::{
        ffi::CStr,
        fs::{self, File},
        io::{self, Write},
        os::{
            fd::AsRawFd,
            unix::{fs::PermissionsExt, process::CommandExt},
        },
        path::Path,
        process::{Command, Output, Stdio},
        thread,
        time::{Duration, Instant},
    };

    const DOMAIN: &str = "domain.synthetic";
    const KEYS: &str = "/disk/keys";
    const ORIGINAL: &str = "/disk/catalog";
    const RECOVERED: &str = "/disk/recovered";
    const DATABASE: &str = "/disk/catalog/catalog.sqlite";
    const JOURNAL: &str = "/disk/catalog/catalog.sqlite-journal";
    const EXPECTED: &str = "/disk/committed-review.json";
    const BASELINE: &str = "/disk/committed.sqlite";
    const CGROUP: &str = "/sys/fs/cgroup";
    const WRITER: &str = "/sys/fs/cgroup/archive-writer";

    pub fn run(phase: &str) {
        // SAFETY: the checks read current process identity and permit only the guest init.
        let guest_init = unsafe { libc::getpid() == 1 && libc::geteuid() == 0 };
        assert!(guest_init && fs::metadata("/.ds-catalog-interruption").is_ok());
        fs::create_dir("/fixture-root").unwrap();
        mount(c"tmpfs", c"/fixture-root", c"tmpfs", c"size=96m,mode=0755");
        for dir in [
            "dev",
            "proc",
            "lib64",
            "sources",
            "disk",
            "sys",
            "sys/fs",
            "sys/fs/cgroup",
        ] {
            fs::create_dir(Path::new("/fixture-root").join(dir)).unwrap();
        }
        for library in fs::read_dir("/lib64").unwrap() {
            let library = library.unwrap();
            fs::copy(
                library.path(),
                Path::new("/fixture-root/lib64").join(library.file_name()),
            )
            .unwrap();
        }
        fs::copy("/dumbest-security", "/fixture-root/dumbest-security").unwrap();
        // SAFETY: the new root is the private tmpfs created by guest PID 1.
        check(
            unsafe { libc::chroot(c"/fixture-root".as_ptr()) },
            "guest chroot",
        );
        std::env::set_current_dir("/sources").unwrap();
        mount(c"proc", c"/proc", c"proc", c"");
        mount(c"devtmpfs", c"/dev", c"devtmpfs", c"");
        mount(c"/dev/vda", c"/disk", c"btrfs", c"");
        match phase {
            "--guest-seed" | "--guest-seed-sync" => {
                mount(c"cgroup2", c"/sys/fs/cgroup", c"cgroup2", c"");
                seed_and_freeze(phase == "--guest-seed-sync");
            }
            "--guest-recover" | "--guest-recover-changed" => {
                recover(phase == "--guest-recover-changed");
            }
            "--guest-recover-and-hold" => {
                recover(true);
                println!("RECOVERED CATALOG PUBLISHED AND VERIFIED WITHOUT GUEST SHUTDOWN");
                io::stdout().flush().unwrap();
                hold_until_cut();
            }
            "--guest-verify-recovered" => verify_recovered_after_cut(),
            _ => unreachable!(),
        }
        // SAFETY: powering off affects only the test guest identified above.
        check(
            unsafe { libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF) },
            "guest poweroff",
        );
    }

    fn check(result: libc::c_int, action: &str) {
        assert_eq!(result, 0, "{action}: {}", io::Error::last_os_error());
    }

    fn mount(source: &CStr, target: &CStr, kind: &CStr, options: &CStr) {
        // SAFETY: all arguments are live C strings used in the test guest only.
        check(
            unsafe {
                libc::mount(
                    source.as_ptr(),
                    target.as_ptr(),
                    kind.as_ptr(),
                    0,
                    options.as_ptr().cast(),
                )
            },
            target.to_str().unwrap(),
        );
    }

    fn directory(path: &str) {
        use std::{ffi::CString, os::unix::fs::DirBuilderExt};
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        let path = CString::new(path).unwrap();
        // SAFETY: both directories created by this helper belong to the fixture disk.
        check(
            unsafe { libc::chown(path.as_ptr(), 1000, 1000) },
            "synthetic directory ownership",
        );
    }

    fn command(args: &[&str]) -> Command {
        let mut command = Command::new("/dumbest-security");
        command
            .args(args)
            .env_clear()
            .uid(1000)
            .gid(1000)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn success(output: Output) -> Vec<u8> {
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        output.stdout
    }

    fn plan(path: &str, depth: &str) -> Vec<u8> {
        success(
            command(&[
                "scan-partitions",
                "--split-depth",
                depth,
                "--page-size",
                "2",
                "--",
                path,
            ])
            .output()
            .unwrap(),
        )
    }

    fn archive(db: &str, prefix: &str) -> Command {
        let mut command = command(&[
            "capture-partitions",
            db,
            KEYS,
            DOMAIN,
            prefix,
            "--metadata-only",
            "--plan-stream",
            "--archive-plan",
            "--until-partition",
            "1",
        ]);
        command.stdin(Stdio::piped());
        command
    }

    fn save(db: &str, prefix: &str, plan: &[u8]) {
        let mut writer = archive(db, prefix).spawn().unwrap();
        writer.stdin.take().unwrap().write_all(plan).unwrap();
        success(writer.wait_with_output().unwrap());
    }

    fn review(db: &str, prefix: &str) -> Output {
        let mut args = vec![
            "capture-partitions",
            db,
            KEYS,
            DOMAIN,
            prefix,
            "--metadata-only",
            "--plan-stream",
            "--archived-plan",
            "--review",
        ];
        if prefix == "committed" {
            args.extend(["--scans-through", "1"]);
        }
        command(&args).output().unwrap()
    }

    fn verify(db: &str) -> Output {
        command(&["verify", db, KEYS, DOMAIN]).output().unwrap()
    }

    fn seed_and_freeze(synchronous: bool) {
        assert!(
            fs::read_dir("/disk").unwrap().next().is_none(),
            "use an empty fixture filesystem"
        );
        for path in [KEYS, ORIGINAL] {
            directory(path);
        }
        success(command(&["init-key", KEYS]).output().unwrap());
        fs::create_dir("/sources/committed").unwrap();
        File::create_new("/sources/committed/fixture.crt").unwrap();
        save(ORIGINAL, "committed", &plan("/sources/committed", "1"));
        success(verify(ORIGINAL));
        fs::write(EXPECTED, success(review(ORIGINAL, "committed"))).unwrap();
        fs::copy(DATABASE, BASELINE).unwrap();
        fs::set_permissions(BASELINE, fs::Permissions::from_mode(0o600)).unwrap();
        for path in [EXPECTED, BASELINE, DATABASE, ORIGINAL, "/disk"] {
            File::open(path).unwrap().sync_all().unwrap();
        }
        let initial_size = fs::metadata(DATABASE).unwrap().len();

        fs::create_dir("/sources/interrupted").unwrap();
        for group in 0..48 {
            let dir = format!("/sources/interrupted/group-{group:02}");
            fs::create_dir(&dir).unwrap();
            for file in 0..160 {
                File::create_new(format!("{dir}/fixture-{file:03}-{}.crt", "x".repeat(160)))
                    .unwrap();
            }
        }
        let plan = plan("/sources/interrupted", "2");
        assert!(plan.len() > 2 * 1024 * 1024);
        if synchronous {
            // SAFETY: remount the guest's sole virtual data disk. Synchronous
            // writes exercise a cut with partial main-file changes on disk.
            check(
                unsafe {
                    libc::mount(
                        c"/dev/vda".as_ptr(),
                        c"/disk".as_ptr(),
                        c"btrfs".as_ptr(),
                        libc::MS_REMOUNT | libc::MS_SYNCHRONOUS,
                        c"".as_ptr().cast(),
                    )
                },
                "remount the fixture disk for synchronous writes",
            );
        }
        fs::create_dir(WRITER).unwrap();
        // Both the launcher and its isolated SQLCipher worker inherit this group.
        fs::write(format!("{WRITER}/cgroup.procs"), "0").unwrap();
        let mut writer = archive(ORIGINAL, "interrupted").spawn().unwrap();
        fs::write(format!("{CGROUP}/cgroup.procs"), "0").unwrap();
        let mut input = writer.stdin.take().unwrap();
        let _feeding = thread::spawn(move || input.write_all(&plan));
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if writer.try_wait().unwrap().is_some() {
                panic!(
                    "archive exited before the storage checkpoint: {:?}",
                    writer.wait_with_output().unwrap()
                );
            }
            let writing = fs::metadata(DATABASE).unwrap().len() > initial_size
                && fs::metadata(JOURNAL).is_ok_and(|journal| journal.len() > 512);
            if writing {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "archive did not reach the storage checkpoint"
            );
            thread::sleep(Duration::from_millis(1));
        }
        fs::write(format!("{WRITER}/cgroup.freeze"), "1").unwrap();
        loop {
            let events = fs::read_to_string(format!("{WRITER}/cgroup.events")).unwrap();
            if events.lines().any(|line| line == "frozen 1") {
                assert!(events.lines().any(|line| line == "populated 1"));
                break;
            }
            assert!(Instant::now() < deadline, "the writer group did not freeze");
            thread::sleep(Duration::from_millis(1));
        }
        assert!(fs::metadata(DATABASE).unwrap().len() > initial_size);
        assert!(fs::metadata(JOURNAL).unwrap().len() > 512);
        let mut receipt_bytes: libc::c_int = -1;
        // SAFETY: FIONREAD writes an integer for the live launcher stdout pipe.
        check(
            unsafe {
                libc::ioctl(
                    writer.stdout.as_ref().unwrap().as_raw_fd(),
                    libc::FIONREAD,
                    &mut receipt_bytes,
                )
            },
            "read pending receipt byte count",
        );
        assert_eq!(receipt_bytes, 0);
        println!("CATALOG WRITER FROZEN WITH JOURNAL AND NO RECEIPT");
        io::stdout().flush().unwrap();
        hold_until_cut();
    }

    fn hold_until_cut() -> ! {
        // The supervisor drops the VM without a guest shutdown or unmount.
        loop {
            thread::park();
        }
    }

    fn recover(require_partial_write: bool) {
        assert!(fs::read_dir("/sources").unwrap().next().is_none());
        let database = fs::read(DATABASE).unwrap();
        let journal = fs::read(JOURNAL).unwrap();
        assert!(journal.len() > 512);
        let changed = database != fs::read(BASELINE).unwrap();
        println!("Restarted database differs from its stored baseline: {changed}");
        assert!(
            changed || !require_partial_write,
            "main-file changes did not survive the cut"
        );
        let refusal = verify(ORIGINAL);
        assert_eq!(refusal.status.code(), Some(1), "{refusal:?}");
        assert!(refusal.stdout.is_empty());
        directory(RECOVERED);
        success(
            command(&["recover-catalog", ORIGINAL, KEYS, DOMAIN, RECOVERED])
                .output()
                .unwrap(),
        );
        assert_eq!(fs::read(DATABASE).unwrap(), database);
        assert_eq!(fs::read(JOURNAL).unwrap(), journal);
        assert_eq!(
            success(review(RECOVERED, "committed")),
            fs::read(EXPECTED).unwrap()
        );
        let missing = review(RECOVERED, "interrupted");
        assert_eq!(missing.status.code(), Some(1), "{missing:?}");
        assert!(missing.stdout.is_empty());
        fs::create_dir("/sources/replacement").unwrap();
        File::create_new("/sources/replacement/other.crt").unwrap();
        save(RECOVERED, "interrupted", &plan("/sources/replacement", "1"));
        success(verify(RECOVERED));
        println!("CATALOG RECOVERY VERIFIED AFTER VIRTUAL POWER CUT");
        io::stdout().flush().unwrap();
    }

    fn verify_recovered_after_cut() {
        assert!(fs::read_dir("/sources").unwrap().next().is_none());
        let verification = verify(RECOVERED);
        if !verification.status.success() {
            println!(
                "Restarted recovery has a database file: {}; rollback journal: {}",
                Path::new("/disk/recovered/catalog.sqlite").is_file(),
                Path::new("/disk/recovered/catalog.sqlite-journal").is_file(),
            );
            let diagnosis = command(&["doctor", "--catalog", RECOVERED, KEYS, DOMAIN])
                .output()
                .unwrap();
            eprintln!("{}", String::from_utf8_lossy(&diagnosis.stderr).trim_end());
        }
        success(verification);
        assert_eq!(
            success(review(RECOVERED, "committed")),
            fs::read(EXPECTED).unwrap()
        );
        success(review(RECOVERED, "interrupted"));
        println!("PUBLISHED RECOVERY SURVIVED A SECOND VIRTUAL POWER CUT");
        io::stdout().flush().unwrap();
    }
}

fn main() {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if let Some(
        phase @ ("--guest-seed"
        | "--guest-seed-sync"
        | "--guest-recover"
        | "--guest-recover-changed"
        | "--guest-recover-and-hold"
        | "--guest-verify-recovered"),
    ) = std::env::args().nth(1).as_deref()
    {
        guest::run(phase);
    }
}
