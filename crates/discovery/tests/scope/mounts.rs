use ds_domain::SkipReason;
use ds_isolation::{FileVersion, GuardError, OfflineGuard};
use std::{
    env, fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::{ffi::OsStrExt, fs::DirBuilderExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
};

fn namespace(name: &str) -> PathBuf {
    fs::read_link(Path::new("/proc/self/ns").join(name)).unwrap()
}

pub fn run() -> bool {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [phase, root, parent_mount, parent_user] if phase == "--mount-supervisor" => {
            assert_ne!(namespace("mnt"), Path::new(parent_mount));
            assert_ne!(namespace("user"), Path::new(parent_user));
            supervise(Path::new(root));
            return true;
        }
        [phase, root] if phase == "--mount-probe" => {
            probe(Path::new(root));
            return true;
        }
        [phase, root] if phase == "--mount-table-overmount" => {
            let guard = OfflineGuard::enter().unwrap();
            let before = guard.scan_mount_snapshot().unwrap();
            wait_for_change();
            assert!(matches!(
                OfflineGuard::enter(),
                Err(GuardError::MountPolicy)
            ));
            let after = guard.scan_mount_snapshot().unwrap();
            let changes = after.changes_since(&before);
            assert!(changes.affects(&mount_table(std::process::id())));
            assert!(!changes.affects(Path::new(root)));
            return true;
        }
        [phase, _]
            if phase == "--startup-status-overmount"
                || phase == "--startup-task-overmount"
                || phase == "--startup-fd-overmount" =>
        {
            let guard = OfflineGuard::enter().unwrap();
            guard.require_snapshot_output().unwrap();
            wait_for_change();
            assert!(ds_isolation::MountPolicy::current().is_ok());
            let expected = if phase == "--startup-status-overmount" {
                GuardError::StartupPrivileges
            } else {
                GuardError::StartupDescriptors
            };
            assert_eq!(OfflineGuard::enter().err(), Some(expected));
            if phase == "--startup-fd-overmount" {
                assert_eq!(
                    guard.require_snapshot_output(),
                    Err(GuardError::StartupDescriptors)
                );
            }
            return true;
        }
        [phase, root] if phase == "--partition-mounts" || phase == "--nested-partition-mounts" => {
            let guard = OfflineGuard::enter().unwrap();
            wait_for_change();
            let root = Path::new(root);
            let nested = phase == "--nested-partition-mounts";
            let plan = ds_discovery::partitions::plan_split(
                &guard,
                root,
                if nested { 2 } else { 1 },
                16,
                std::time::Duration::from_secs(3),
                &AtomicBool::new(false),
            )
            .unwrap();
            let plan = serde_json::to_value(plan).unwrap();
            assert_eq!(plan["skipped"], serde_json::json!({"device_boundary": 2}));
            assert_eq!(plan["complete_directory_listing"], false);
            assert_eq!(plan["partitions"].as_array().unwrap().len(), 1);
            assert_eq!(
                plan["partitions"][0]["targets_hex"],
                serde_json::json!([ds_domain::path_hex(
                    root.join(if nested {
                        "branch/local.env"
                    } else {
                        "local.env"
                    })
                    .as_os_str()
                    .as_bytes()
                )])
            );
            return true;
        }
        [phase, root] if phase == "--partition-summary-mounts" => {
            let guard = OfflineGuard::enter().unwrap();
            wait_for_change();
            let summary = ds_discovery::partitions::summarize_tree(
                &guard,
                Path::new(root),
                ds_discovery::partitions::SummaryOptions {
                    split_depth: 1,
                    listing: ds_discovery::Limits::default(),
                    partition: ds_discovery::Limits {
                        entries: 1,
                        ..Default::default()
                    },
                    registry: ds_discovery::profiles::Registry::default(),
                    refine_entry_limits: true,
                    excluded_children: Default::default(),
                },
                &AtomicBool::new(false),
            )
            .unwrap();
            assert!(!summary.complete());
            let summary = serde_json::to_value(summary).unwrap();
            assert_eq!(summary["listing"]["complete"], true);
            assert_eq!(summary["refinements"]["replaced"], 1);
            assert_eq!(
                summary["refinements"]["skipped"],
                serde_json::json!({"device_boundary": 3})
            );
            assert_eq!(summary["partitions"]["planned"], 1);
            assert_eq!(summary["partitions"]["complete"], 1);
            assert_eq!(summary["totals"]["candidate_paths"], 1);
            assert_eq!(summary["content_examined"], false);
            return true;
        }
        [phase, root] if phase == "--refined-plan-mounts" => {
            use ds_discovery::{partitions, Limits};
            let guard = OfflineGuard::enter().unwrap();
            wait_for_change();
            let root = Path::new(root);
            let pages = partitions::plan_refined_pages(
                &guard,
                root,
                partitions::RefinedPlanOptions {
                    split_depth: 1,
                    listing: Limits::default(),
                    partition_entries: 1,
                    partition_time: Limits::default().time,
                    page_size: std::num::NonZeroUsize::new(8).unwrap(),
                    excluded_children: Default::default(),
                    coalesce_small_directories: false,
                },
                &AtomicBool::new(false),
            )
            .unwrap();
            let pages = pages.collect::<Vec<_>>();
            assert_eq!(pages.len(), 1);
            let plan = serde_json::to_value(&pages[0]).unwrap();
            assert_eq!(plan["complete_directory_listing"], false);
            assert_eq!(plan["skipped"], serde_json::json!({"device_boundary": 3}));
            assert_eq!(plan["partitions"].as_array().unwrap().len(), 1);
            assert_eq!(
                plan["partitions"][0]["targets_hex"],
                serde_json::json!([ds_domain::path_hex(
                    root.join("branch/local.env").as_os_str().as_bytes()
                )])
            );
            assert!(partitions::Plan::decode(&serde_json::to_vec(&plan).unwrap()).is_some());
            return true;
        }
        [phase, root] if phase == "--watch-detached-mount" => {
            watch_detached_mount(Path::new(root));
            return true;
        }
        [phase, root] if phase == "--scan-late-mount" || phase == "--scan-remounted-scope" => {
            scan_late_mount(Path::new(root), true, true);
            return true;
        }
        [phase, root] if phase == "--scan-late-file-mount" || phase == "--scan-unrelated-mount" => {
            scan_late_mount(Path::new(root), false, phase == "--scan-late-file-mount");
            return true;
        }
        [phase, root] if phase == "--watch-late-mount" => {
            watch_late_mount(Path::new(root));
            return true;
        }
        [phase, path] if phase == "--refuse-content-mount" => {
            let guard = OfflineGuard::enter().unwrap();
            wait_for_change();
            assert!(matches!(
                guard.restrict_to_local_file(Path::new(path), 8192),
                Err(ds_isolation::GuardError::MountPolicy)
            ));
            return true;
        }
        [phase, path]
            if phase == "--refuse-content-tree-mount"
                || phase == "--refuse-content-tree-mount-with-skips" =>
        {
            let guard = OfflineGuard::enter().unwrap();
            wait_for_change();
            assert!(matches!(
                guard.restrict_to_local_tree_with_options(
                    Path::new(path),
                    8192,
                    ds_isolation::LocalTreeOptions {
                        skip_unsupported: phase == "--refuse-content-tree-mount-with-skips",
                        ..Default::default()
                    },
                ),
                Err(ds_isolation::GuardError::MountPolicy)
            ));
            return true;
        }
        [phase, path] if phase == "--read-selected-mount" => {
            let guard = OfflineGuard::enter().unwrap();
            wait_for_change();
            let files = guard.restrict_to_local_tree(Path::new(path), 8192).unwrap();
            assert_eq!(files.read().unwrap(), [b"synthetic".as_slice()]);
            return true;
        }
        [phase, root]
            if phase == "--cover-tree-before-read"
                || phase == "--cover-tree-during-read"
                || phase == "--change-mount-outside-tree" =>
        {
            probe_sealed_tree(Path::new(root), phase.to_str().unwrap());
            return true;
        }
        [phase, root, worker] if phase == "--approve-selected-files" => {
            let guard = OfflineGuard::enter().unwrap();
            let root = Path::new(root);
            let versions = ["first", "second"].map(|name| {
                guard
                    .inspect_local_file_version(&root.join(name), 16)
                    .unwrap()
            });
            let mut child = Command::new(env::current_exe().unwrap())
                .arg(worker)
                .arg(root)
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            FileVersion::write_selection_with_context(
                &versions,
                b"approval",
                child.stdin.take().unwrap(),
            )
            .unwrap();
            assert!(child.wait().unwrap().success());
            return true;
        }
        [phase, root]
            if phase == "--cover-versioned-before-read"
                || phase == "--cover-versioned-during-read"
                || phase == "--cover-unselected-sibling" =>
        {
            probe_versioned_files(Path::new(root), phase.to_str().unwrap());
            return true;
        }
        [phase, root] if phase == "--cover-approved-files-with-pipe" => {
            probe_approved_files_with_pipe(Path::new(root));
            return true;
        }
        _ => {}
    }
    if env::var_os("DS_BIND_MOUNT_TEST").as_deref() == Some("1".as_ref()) {
        let root = env::temp_dir().join(format!("ds-bind-mount-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let status = Command::new("timeout")
            .args([
                "--kill-after=2s",
                "20s",
                "unshare",
                "--user",
                "--map-current-user",
                "--mount",
                "--propagation",
                "private",
                "--keep-caps",
            ])
            .arg(env::current_exe().unwrap())
            .arg("--mount-supervisor")
            .arg(&root)
            .arg(namespace("mnt"))
            .arg(namespace("user"))
            .status();
        // The helper's mounts disappear with its private namespace.
        fs::remove_dir_all(&root).unwrap();
        assert!(status.unwrap().success());
        println!("private namespace: bind changes and same-ID remounts checked during scanning, version-approved reads and watch reuse");
    }
    false
}

fn bind(source: &Path, target: &Path) {
    assert!(Command::new("mount")
        .arg("--bind")
        .arg(source)
        .arg(target)
        .status()
        .unwrap()
        .success());
}

fn supervise(root: &Path) {
    let source = root.join("source");
    let scan = root.join("scan");
    let prior = scan.join("prior");
    let later = scan.join("later");
    for path in [&source, &scan, &prior, &later] {
        fs::create_dir(path).unwrap();
    }
    fs::write(source.join("sample.env"), b"synthetic").unwrap();
    fs::write(scan.join("local"), b"synthetic local file").unwrap();
    let partition_root = root.join("partition-root");
    fs::create_dir(&partition_root).unwrap();
    fs::create_dir(partition_root.join("mounted-dir")).unwrap();
    for path in [
        partition_root.join("mounted.env"),
        partition_root.join("local.env"),
    ] {
        fs::File::create_new(path).unwrap();
    }
    bind(&source, &partition_root.join("mounted-dir"));
    bind(
        &source.join("sample.env"),
        &partition_root.join("mounted.env"),
    );
    run_probe("--partition-mounts", &partition_root, || {});
    let split_root = root.join("split-root");
    let branch = split_root.join("branch");
    fs::create_dir_all(branch.join("mounted-dir")).unwrap();
    for path in [branch.join("mounted.env"), branch.join("local.env")] {
        fs::File::create_new(path).unwrap();
    }
    bind(&source, &branch.join("mounted-dir"));
    bind(&source.join("sample.env"), &branch.join("mounted.env"));
    run_probe("--nested-partition-mounts", &split_root, || {});
    let late = branch.join("late.env");
    fs::File::create_new(&late).unwrap();
    run_probe("--partition-summary-mounts", &split_root, || {
        bind(&source.join("sample.env"), &late)
    });
    assert!(Command::new("umount")
        .arg(&late)
        .status()
        .unwrap()
        .success());
    run_probe("--refined-plan-mounts", &split_root, || {
        bind(&source.join("sample.env"), &late)
    });
    bind(&source, &prior);
    run_probe("--read-selected-mount", &prior, || {});
    run_probe("--refuse-content-tree-mount", &scan, || {});
    run_probe("--mount-probe", &scan, || {
        bind(&source, &later);
        assert!(Command::new("umount")
            .arg(&prior)
            .status()
            .unwrap()
            .success());
    });
    run_probe("--watch-detached-mount", &later, || {
        // The watcher holds a descriptor on this fixture mount. Detach it
        // inside the private namespace while that descriptor remains open.
        assert!(Command::new("umount")
            .arg("--lazy")
            .arg(&later)
            .status()
            .unwrap()
            .success());
    });
    run_probe("--refuse-content-tree-mount", &scan, || {
        bind(&source, &later)
    });
    run_probe("--refuse-content-tree-mount-with-skips", &scan, || {});
    let sample = source.join("sample.env");
    let mounted_file = scan.join("file-prior");
    let late_file = scan.join("file-later");
    fs::File::create_new(&mounted_file).unwrap();
    fs::File::create_new(&late_file).unwrap();
    bind(&sample, &mounted_file);
    run_probe("--refuse-content-mount", &mounted_file, || {});
    run_probe("--refuse-content-mount", &late_file, || {
        bind(&sample, &late_file)
    });

    let active = root.join("late-check");
    let watched = root.join("watched");
    for path in [
        active.clone(),
        active.join("first"),
        active.join("first/finished"),
        active.join("second"),
        watched.clone(),
        watched.join("finished"),
        watched.join("signal"),
    ] {
        fs::create_dir(path).unwrap();
    }
    for path in [
        active.join("first/finished/earlier.env"),
        watched.join("finished/earlier.env"),
        watched.join("signal/local.env"),
    ] {
        fs::write(path, b"synthetic fixture").unwrap();
    }
    for n in 0..300 {
        fs::File::create_new(active.join(format!("second/{n:03}.env"))).unwrap();
    }
    run_probe("--scan-late-mount", &active, || {
        bind(&source, &active.join("first/finished"));
    });
    run_probe("--watch-late-mount", &watched, || {
        bind(&source, &watched.join("finished"));
        fs::write(
            watched.join("signal/local.env"),
            b"modified synthetic fixture",
        )
        .unwrap();
    });

    let active = root.join("late-file-check");
    let watched = root.join("watched-file");
    for path in [
        &active,
        &active.join("first"),
        &active.join("second"),
        &watched,
    ] {
        fs::create_dir(path).unwrap();
    }
    let unrelated = root.join("unrelated.env");
    for path in [
        &active.join("first/covered.env"),
        &watched.join("covered.env"),
        &watched.join("stable.env"),
        &unrelated,
    ] {
        fs::write(path, b"synthetic fixture").unwrap();
    }
    for n in 0..300 {
        fs::File::create_new(active.join(format!("second/{n:03}.env"))).unwrap();
    }
    run_probe("--scan-unrelated-mount", &active, || {
        bind(&sample, &unrelated)
    });
    run_probe("--scan-late-file-mount", &active, || {
        bind(&sample, &active.join("first/covered.env"));
    });
    // Cover a file without modifying an entry in the watched directory.
    run_probe("--watch-late-mount", &watched, || {
        bind(&sample, &watched.join("covered.env"));
    });

    let active = root.join("remounted-scope");
    let remounted = active.join("first");
    fs::create_dir_all(active.join("second")).unwrap();
    fs::create_dir(&remounted).unwrap();
    for n in 0..300 {
        fs::File::create_new(active.join(format!("second/{n:03}.env"))).unwrap();
    }
    bind(&source, &remounted);
    run_probe("--scan-remounted-scope", &active, || {
        remount_readonly(&remounted)
    });
    check_superblock_remount(root);

    let tree = root.join("content-tree");
    fs::create_dir(&tree).unwrap();
    for (name, bytes) in [("first", &b"first"[..]), ("second", &b"second"[..])] {
        fs::write(tree.join(name), bytes).unwrap();
    }
    let external = root.join("outside-tree");
    fs::File::create_new(&external).unwrap();
    run_sealed_tree_probe("--change-mount-outside-tree", &tree, || {
        bind(&sample, &external);
    });
    for phase in ["--cover-tree-before-read", "--cover-tree-during-read"] {
        let target = tree.join("first");
        run_sealed_tree_probe(phase, &tree, || bind(&sample, &target));
        unmount(&target);
    }
    let sibling = tree.join("unselected");
    fs::File::create_new(&sibling).unwrap();
    for (phase, target) in [
        ("--cover-unselected-sibling", sibling),
        ("--cover-versioned-before-read", tree.join("first")),
        ("--cover-versioned-during-read", tree.join("first")),
    ] {
        let mut command = probe_command("--approve-selected-files", &tree);
        command.arg(phase).stdin(Stdio::null());
        run_sealed_probe(&mut command, phase, None, || bind(&sample, &target));
        unmount(&target);
    }
    // Keep the selected versions and mount ID fixed while changing its flags.
    bind(&tree, &tree);
    let phase = "--cover-versioned-during-read";
    let mut command = probe_command("--approve-selected-files", &tree);
    command.arg(phase).stdin(Stdio::null());
    run_sealed_probe(&mut command, phase, None, || remount_readonly(&tree));
    unmount(&tree);

    let target = tree.join("first");
    let phase = "--cover-approved-files-with-pipe";
    let mut command = probe_command(phase, &tree);
    command.stdin(Stdio::piped());
    run_sealed_probe(&mut command, phase, Some(b"synthetic input"), || {
        bind(&sample, &target);
    });
    unmount(&target);
    run_probe_with_pid("--mount-table-overmount", root, |pid| {
        bind(&mount_table(std::process::id()), &mount_table(pid));
    });
    for (phase, entry) in [
        ("--startup-status-overmount", "status"),
        ("--startup-task-overmount", "task"),
        ("--startup-fd-overmount", "fd"),
    ] {
        run_probe_with_pid(phase, root, |pid| {
            let path = Path::new("/proc").join(pid.to_string()).join(entry);
            // Cover the worker's entry with itself, keeping its kernel data.
            bind(&path, &path);
        });
    }
}

fn mount_table(pid: u32) -> PathBuf {
    Path::new("/proc").join(pid.to_string()).join("mountinfo")
}

fn mount_snapshot(target: &Path) -> (u64, bool, bool) {
    let raw = fs::read_to_string(mount_table(std::process::id())).unwrap();
    raw.lines()
        .find_map(|line| {
            let (mount, filesystem) = line.split_once(" - ").unwrap();
            let fields: Vec<_> = mount.split_ascii_whitespace().take(6).collect();
            if Path::new(fields.get(4)?) != target {
                return None;
            }
            Some((
                fields[0].parse().unwrap(),
                fields.get(5)?.split(',').any(|flag| flag == "ro"),
                filesystem
                    .split_ascii_whitespace()
                    .nth(2)?
                    .split(',')
                    .any(|flag| flag == "ro"),
            ))
        })
        .expect("fixture mount recorded by the kernel")
}

fn remount_readonly(target: &Path) {
    let (id, readonly, super_readonly) = mount_snapshot(target);
    assert!(!readonly);
    assert!(Command::new("mount")
        .args(["-o", "remount,bind,ro"])
        .arg(target)
        .status()
        .unwrap()
        .success());
    assert_eq!(mount_snapshot(target), (id, true, super_readonly));
}

fn check_superblock_remount(root: &Path) {
    let primary = root.join("superblock-primary");
    let active = root.join("superblock-scope");
    let alias = active.join("first");
    fs::create_dir(&primary).unwrap();
    fs::create_dir_all(&alias).unwrap();
    fs::create_dir(active.join("second")).unwrap();
    assert!(Command::new("mount")
        .args(["-t", "tmpfs", "-o", "size=1m", "tmpfs"])
        .arg(&primary)
        .status()
        .unwrap()
        .success());
    fs::write(primary.join("sample.env"), b"synthetic").unwrap();
    bind(&primary, &alias);
    for n in 0..300 {
        fs::File::create_new(active.join(format!("second/{n:03}.env"))).unwrap();
    }
    let (id, readonly, super_readonly) = mount_snapshot(&alias);
    assert!(!readonly && !super_readonly);
    let remount = |options, expected| {
        assert!(Command::new("mount")
            .args(["-o", options])
            .arg(&primary)
            .status()
            .unwrap()
            .success());
        assert_eq!(mount_snapshot(&alias), (id, false, expected));
    };
    run_probe("--scan-remounted-scope", &active, || {
        remount("remount,ro", true);
    });

    remount("remount,rw", false);
    fs::write(primary.join("first"), b"first").unwrap();
    fs::write(primary.join("second"), b"second").unwrap();
    let phase = "--cover-versioned-during-read";
    let mut command = probe_command("--approve-selected-files", &alias);
    command.arg(phase).stdin(Stdio::null());
    run_sealed_probe(&mut command, phase, None, || {
        remount("remount,ro", true);
    });
    unmount(&alias);
    unmount(&primary);
}

fn run_probe(phase: &str, path: &Path, change: impl FnOnce()) {
    run_probe_with_pid(phase, path, |_| change());
}

fn run_probe_with_pid(phase: &str, path: &Path, change: impl FnOnce(u32)) {
    let mut child = probe_command(phase, path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut response = BufReader::new(child.stdout.take().unwrap());
    let mut ready = String::new();
    response.read_line(&mut ready).unwrap();
    if ready != "ready\n" {
        let out = child.wait_with_output().unwrap();
        panic!(
            "mount probe refused startup: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    change(child.id());
    child.stdin.take().unwrap().write_all(b"changed\n").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn probe_command(phase: &str, path: &Path) -> Command {
    let mut command = Command::new("setpriv");
    command
        .args([
            "--bounding-set=-all",
            "--inh-caps=-all",
            "--ambient-caps=-all",
            "--no-new-privs",
        ])
        .arg(env::current_exe().unwrap())
        .arg(phase)
        .arg(path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn run_sealed_tree_probe(phase: &str, path: &Path, change: impl FnOnce()) {
    run_sealed_probe(
        probe_command(phase, path).stdin(Stdio::null()),
        phase,
        None,
        change,
    );
}

fn run_sealed_probe(
    command: &mut Command,
    phase: &str,
    stdin: Option<&[u8]>,
    change: impl FnOnce(),
) {
    let mut child = command.spawn().unwrap();
    if let Some(stdin) = stdin {
        child.stdin.take().unwrap().write_all(stdin).unwrap();
    }
    let mut notices = BufReader::new(child.stderr.take().unwrap());
    let mut ready = String::new();
    notices.read_line(&mut ready).unwrap();
    let capacity: usize = ready.trim().parse().expect(&ready);
    change();
    let mut response = child.stdout.take().unwrap();
    response.read_exact(&mut vec![0; capacity]).unwrap();
    let mut resumed = String::new();
    response.read_to_string(&mut resumed).unwrap();
    assert_eq!(resumed, "resume\n");
    let mut errors = String::new();
    notices.read_to_string(&mut errors).unwrap();
    assert!(child.wait().unwrap().success(), "{phase}: {errors}");
}

fn fill_signal_pipe() -> usize {
    // SAFETY: F_GETPIPE_SZ only queries the pipe on stdout and takes no argument.
    let capacity = unsafe { libc::fcntl(libc::STDOUT_FILENO, libc::F_GETPIPE_SZ) };
    assert!(capacity > 0);
    std::io::stdout()
        .write_all(&vec![0; capacity as usize])
        .unwrap();
    std::io::stdout().flush().unwrap();
    capacity as usize
}

fn wait_on_signal_pipe(capacity: usize) {
    // The supervisor releases the full stdout pipe only after the mount has changed.
    eprintln!("{capacity}");
    std::io::stdout().write_all(b"resume\n").unwrap();
    std::io::stdout().flush().unwrap();
}

fn probe_sealed_tree(root: &Path, phase: &str) {
    let capacity = fill_signal_pipe();
    let guard = OfflineGuard::enter().unwrap();
    let inputs = guard.restrict_to_local_tree(root, 16).unwrap();
    let before_read = phase == "--cover-tree-before-read";
    if before_read {
        wait_on_signal_pipe(capacity);
    }
    let mut buffers = [[0xff; 17]; 2];
    let result = inputs.read_samples_into(buffers.iter_mut().enumerate().map(|(index, buffer)| {
        if !before_read && index == 1 {
            wait_on_signal_pipe(capacity);
        }
        &mut buffer[..]
    }));
    match phase {
        "--cover-tree-before-read" => {
            assert!(result.is_none());
            assert_eq!(buffers, [[0xff; 17]; 2]);
        }
        "--cover-tree-during-read" => {
            assert!(result.is_none());
            assert_eq!(&buffers[0][..5], &[0; 5]);
            assert_eq!(&buffers[1][..6], &[0; 6]);
        }
        _ => {
            assert_eq!(result.unwrap().len(), 2);
            assert_eq!(&buffers[0][..5], b"first");
            assert_eq!(&buffers[1][..6], b"second");
        }
    }
}

fn probe_versioned_files(root: &Path, phase: &str) {
    let capacity = fill_signal_pipe();
    let guard = OfflineGuard::enter().unwrap();
    let inputs = guard
        .restrict_to_versioned_local_files(&[root.join("first"), root.join("second")], 16)
        .unwrap();
    let before_read = phase == "--cover-versioned-before-read";
    if before_read {
        wait_on_signal_pipe(capacity);
    }
    let mut buffers = [[0xff; 17]; 2];
    let mut context = [0xff; 9];
    let windows = buffers.iter_mut().enumerate().map(|(index, buffer)| {
        if !before_read && index == 1 {
            wait_on_signal_pipe(capacity);
        }
        &mut buffer[..]
    });
    let result = inputs.read_into_with_context(windows, &mut context);
    assert_eq!(context[8], 0xff);
    match phase {
        "--cover-versioned-before-read" => {
            assert!(result.is_none());
            assert_eq!(buffers, [[0xff; 17]; 2]);
            assert_eq!(&context[..8], &[0; 8]);
        }
        "--cover-versioned-during-read" => {
            assert!(result.is_none());
            assert_eq!(&buffers[0][..5], &[0; 5]);
            assert_eq!(&buffers[1][..6], &[0; 6]);
            assert_eq!(&context[..8], &[0; 8]);
        }
        _ => {
            assert_eq!(result, Some((vec![5, 6], 8)));
            assert_eq!(&buffers[0][..5], b"first");
            assert_eq!(&buffers[1][..6], b"second");
            assert_eq!(&context[..8], b"approval");
        }
    }
}

fn probe_approved_files_with_pipe(root: &Path) {
    let capacity = fill_signal_pipe();
    let guard = OfflineGuard::enter().unwrap();
    let path = root.join("first");
    let version = guard.inspect_local_file_version(&path, 16).unwrap();
    let inputs = guard
        .restrict_to_approved_files_and_pipe([(&path, 16, &version)])
        .unwrap();
    wait_on_signal_pipe(capacity);
    let mut file = [0xff; 17];
    let mut pipe = [0xff; 16];
    assert!(inputs.read_into(&mut file, &mut pipe).is_none());
    assert_eq!(file, [0xff; 17]);
    assert_eq!(pipe, [0xff; 16]);
    let mut unread = [0; 15];
    std::io::stdin().read_exact(&mut unread).unwrap();
    assert_eq!(&unread, b"synthetic input");
}

fn unmount(path: &Path) {
    assert!(Command::new("umount").arg(path).status().unwrap().success());
}

fn probe(scan: &Path) {
    let prior = scan.join("prior");
    let later = scan.join("later");
    let guard = OfflineGuard::enter().unwrap();
    guard.restrict_scan([scan.to_path_buf()], None).unwrap();
    let pinned = guard.target(scan).unwrap();
    assert!(guard.target(&prior.join("sample.env")).is_ok());
    assert_eq!(
        guard.child(&pinned, &prior).unwrap_err().raw_os_error(),
        Some(libc::EXDEV)
    );
    assert!(guard.target(&later).is_ok());
    wait_for_change();
    for changed in [&prior, &later] {
        assert_eq!(
            guard.target(changed).unwrap_err().raw_os_error(),
            Some(libc::EXDEV)
        );
    }
}

fn watch_detached_mount(root: &Path) {
    let guard = OfflineGuard::enter().unwrap();
    guard.restrict_scan([root.to_owned()], None).unwrap();
    let mut reports = 0;
    let result = ds_discovery::watch::follow(&guard, root, 5, &AtomicBool::new(false), |update| {
        reports += 1;
        assert_eq!(update.pass, 1);
        assert_eq!(update.coverage.unique_candidates, 1);
        assert!(update.coverage.complete_within_requested_scope);
        wait_for_change();
        Ok(())
    });
    assert_eq!(reports, 1);
    assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::EXDEV));
}

fn scan_late_mount(root: &Path, track_versions: bool, expect_change: bool) {
    let first = root.join("first");
    let second = root.join("second");
    let guard = OfflineGuard::enter().unwrap();
    guard
        .restrict_scan([first.clone(), second.clone()], None)
        .unwrap();
    let targets = [first, second.clone()];
    let mut progress = |progress: ds_discovery::Progress| {
        if progress.visited == 256 && !progress.finished {
            assert!(progress.candidates > 1);
            wait_for_change();
        }
    };
    let limits = ds_discovery::Limits::default();
    let cancel = AtomicBool::new(false);
    let report = if track_versions {
        let (report, anchors) = ds_discovery::scan_with_file_objects(
            &guard,
            &targets,
            true,
            limits,
            &cancel,
            &mut progress,
        )
        .unwrap();
        assert_eq!(anchors.len(), report.candidates.len());
        report
    } else {
        ds_discovery::scan_with_progress(&guard, &targets, true, limits, &cancel, &mut progress)
            .unwrap()
    };
    assert!(report.structurally_valid());
    assert_eq!(report.complete_within_requested_scope, !expect_change);
    if !expect_change {
        assert_eq!(report.candidates.len(), 301);
        return;
    }
    assert_eq!(report.skipped[&SkipReason::ChangedDuringScan], 1);
    assert_eq!(report.candidates.len(), 300);
    let prefix = ds_domain::path_hex(second.join("").as_os_str().as_bytes());
    assert!(report
        .candidates
        .iter()
        .all(|candidate| candidate.path_hex.starts_with(&prefix)));
}

fn watch_late_mount(root: &Path) {
    let guard = OfflineGuard::enter().unwrap();
    guard.restrict_scan([root.to_owned()], None).unwrap();
    let cancel = AtomicBool::new(false);
    let mut reports = 0;
    let result = ds_discovery::watch::follow(&guard, root, 5, &cancel, |update| {
        reports += 1;
        assert_eq!(update.pass, reports);
        assert!(!update.selective);
        if update.pass == 1 {
            assert_eq!(update.coverage.unique_candidates, 2);
            assert!(update.coverage.complete_within_requested_scope);
            wait_for_change();
        } else {
            assert_eq!(update.coverage.unique_candidates, 1);
            assert!(!update.coverage.complete_within_requested_scope);
            cancel.store(true, Ordering::Relaxed);
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(reports, 2);
    assert_eq!(result, ds_discovery::watch::End::Cancelled);
}

fn wait_for_change() {
    println!("ready");
    std::io::stdout().flush().unwrap();
    let mut request = String::new();
    std::io::stdin().read_line(&mut request).unwrap();
    assert_eq!(request, "changed\n");
}
