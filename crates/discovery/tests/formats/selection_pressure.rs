use ds_discovery::formats::{project_google_external_account_lineage, MAX_INPUT};
use ds_domain::formats::{lineage::FileReference, MAX_SAMPLES};
use std::{
    fs,
    io::{self, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{self, ChildStdin, Command, Stdio},
};

fn selection(root: &Path) -> Vec<PathBuf> {
    (0..MAX_SAMPLES)
        .map(|index| root.join(format!("sample-{index}")))
        .collect()
}

pub fn check() {
    let exe = std::env::current_exe().unwrap();
    let root = exe
        .parent()
        .unwrap()
        .join(format!("ds-reference-pressure-{}", process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let files = selection(&root);
    fs::write(
        &files[0],
        br#"{"type":"external_account","audience":"synthetic","subject_token_type":"synthetic","credential_source":{"file":"sample-63"}}"#,
    )
    .unwrap();
    for file in &files[1..] {
        fs::write(file, b"synthetic-token").unwrap();
    }
    let result = Command::new(exe)
        .env_clear()
        .arg("--selection-pressure")
        .arg(&root)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    fs::remove_dir_all(&root).unwrap();
    assert!(
        result.status.success() && result.stdout.is_empty() && result.stderr.is_empty(),
        "{result:?}"
    );
}

pub fn worker(root: PathBuf) {
    let guard = ds_isolation::OfflineGuard::enter().unwrap();
    let selection = guard
        .restrict_to_local_files(&selection(&root), MAX_INPUT)
        .unwrap();
    reserve_address_space(128 * 1024);
    assert!(Vec::<u8>::new()
        .try_reserve_exact(MAX_SAMPLES * (MAX_INPUT + 1))
        .is_err());
    let lineage =
        project_google_external_account_lineage(selection, "2099-06-03T00:00:00Z", Some(&root))
            .unwrap();
    assert_eq!(
        lineage.google_external_account().unwrap().token_file,
        FileReference::Selected {
            occurrence: (MAX_SAMPLES - 1) as u16
        }
    );
    assert!(lineage
        .format()
        .sample_evidence((MAX_SAMPLES - 1) as u8)
        .is_some());
}

fn reserve_address_space(chunk: usize) {
    let mut last = libc::MAP_FAILED;
    for _ in 0..(256 * 1024 * 1024 / chunk) {
        // SAFETY: fresh anonymous, inaccessible virtual memory in this child.
        let next = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                chunk,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if next == libc::MAP_FAILED {
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::ENOMEM)
            );
            break;
        }
        last = next;
    }
    assert_ne!(last, libc::MAP_FAILED);
    // SAFETY: this releases only the most recent reservation in this child.
    assert_eq!(unsafe { libc::munmap(last, chunk) }, 0);
}

pub fn check_kubernetes() {
    const MANIFEST: &[u8] = include_bytes!("../../../../fixtures/kubernetes-references-v1.yaml");
    let run = |mode: &str, input: &[u8]| run_pipe_worker(&[mode], input);
    let healthy = run("--kubernetes-control", MANIFEST);
    assert!(!healthy.is_empty());
    assert_eq!(run("--kubernetes-pressure", MANIFEST), healthy);

    let mut padded = MANIFEST.to_vec();
    padded.resize(ds_discovery::kubernetes::MAX_INPUT, b'\n');
    assert_eq!(run("--kubernetes-control", &padded), healthy);
    assert!(run("--kubernetes-pressure", &padded).is_empty());
    padded.push(b'\n');
    assert!(run("--kubernetes-control", &padded).is_empty());
}

fn run_pipe_worker(args: &[&str], input: &[u8]) -> Vec<u8> {
    run_worker(args, |mut pipe| {
        if let Err(error) = pipe.write_all(input) {
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        }
    })
}

fn run_worker(args: &[&str], send: impl FnOnce(ChildStdin)) -> Vec<u8> {
    let exe = std::env::current_exe().unwrap();
    let mut child = Command::new(exe)
        .env_clear()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    send(child.stdin.take().unwrap());
    let result = child.wait_with_output().unwrap();
    assert!(
        result.status.success() && result.stderr.is_empty(),
        "{args:?}: {} {}",
        result.status,
        String::from_utf8_lossy(&result.stderr)
    );
    result.stdout
}

fn hold_input_memory(limit: usize) -> [Vec<u8>; 8] {
    let mut held: [Vec<u8>; 8] = Default::default();
    reserve_address_space(16 * 1024);
    for buffer in &mut held {
        if buffer.try_reserve_exact(limit + 1).is_err() {
            break;
        }
    }
    assert!(Vec::<u8>::new().try_reserve_exact(limit + 1).is_err());
    held
}

pub fn kubernetes_worker(pressure: bool) {
    use ds_discovery::kubernetes::{snapshot_pipe, MAX_INPUT};

    let guard = ds_isolation::OfflineGuard::enter().unwrap();
    let pipe = guard.restrict_to_snapshot_pipe().unwrap();
    let held = pressure.then(|| hold_input_memory(MAX_INPUT));
    let snapshot = snapshot_pipe(pipe, "2099-06-03T00:00:00Z");
    drop(held);
    if let Some(snapshot) = snapshot {
        std::io::stdout()
            .write_all(&snapshot.encode().unwrap())
            .unwrap();
    }
}

pub fn check_keepass_input() {
    use ds_discovery::kdbx::MAX_DATABASE_BYTES;

    const PASSWORD: &[u8] = b"SYNTHETIC vault envelope only";
    let exe = std::env::current_exe().unwrap();
    let root = exe
        .parent()
        .unwrap()
        .join(format!("ds-keepass-pressure-{}", process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let earlier = root.join("earlier.kdbx");
    let later = root.join("later.kdbx");
    let large = root.join("large.kdbx");
    fs::write(
        &earlier,
        include_bytes!("../../../../fixtures/kdbx-inventory-v1.kdbx"),
    )
    .unwrap();
    fs::write(
        &later,
        include_bytes!("../../../../fixtures/kdbx-comparison-later-v1.kdbx"),
    )
    .unwrap();
    let large_file = fs::File::create(&large).unwrap();
    large_file.set_len(MAX_DATABASE_BYTES as u64).unwrap();

    let run = |mode, files: &[&std::path::Path]| {
        let mut args = vec!["--keepass-input", mode];
        args.extend(files.iter().map(|file| file.to_str().unwrap()));
        run_pipe_worker(&args, PASSWORD)
    };
    for files in [
        &[earlier.as_path()][..],
        &[earlier.as_path(), later.as_path()][..],
    ] {
        let healthy = run("control", files);
        assert!(!healthy.is_empty());
        assert_eq!(run("pressure", files), healthy);
    }
    assert!(run("pressure", &[&large]).is_empty());
    assert!(run("pressure", &[&earlier, &large]).is_empty());

    large_file.set_len(MAX_DATABASE_BYTES as u64 + 1).unwrap();
    assert!(run("oversize", &[&large]).is_empty());
    fs::remove_dir_all(&root).unwrap();
}

pub fn keepass_input_worker() {
    use ds_discovery::kdbx::{compare_files, inventory_file, ComparisonInput, MAX_DATABASE_BYTES};

    const EARLIER: &str = "2099-06-01T00:00:00Z";
    const LATER: &str = "2099-06-02T00:00:00Z";
    const COMPARED: &str = "2099-06-03T00:00:00Z";
    let mut args = std::env::args_os().skip(2);
    let mode = args.next().unwrap();
    let earlier = PathBuf::from(args.next().unwrap());
    let select = ds_isolation::OfflineGuard::enter().unwrap();
    let apply_pressure = || {
        if mode == "pressure" {
            reserve_address_space(1024 * 1024);
            assert!(Vec::<u8>::new()
                .try_reserve_exact(MAX_DATABASE_BYTES + 1)
                .is_err());
        }
    };
    let output = if let Some(later) = args.next().map(PathBuf::from) {
        let files = select
            .restrict_to_local_files_and_pipe([
                (&earlier, MAX_DATABASE_BYTES),
                (&later, MAX_DATABASE_BYTES),
            ])
            .unwrap();
        apply_pressure();
        compare_files(ComparisonInput::Password(files), [EARLIER, LATER], COMPARED)
            .and_then(|report| report.encode())
    } else {
        let files = select.restrict_to_local_file_and_pipe(&earlier, MAX_DATABASE_BYTES);
        if mode == "oversize" {
            assert!(files.is_err());
            return;
        }
        let files = files.unwrap();
        apply_pressure();
        inventory_file(files)
            .and_then(|inventory| inventory.snapshot(EARLIER))
            .and_then(|snapshot| snapshot.encode())
    };
    if let Some(output) = output {
        std::io::stdout().write_all(&output).unwrap();
    }
}

const PUBLIC_CERTIFICATE: &[u8] =
    include_bytes!("../../../../fixtures/x509-public-inventory-v1.txt");
const EVALUATED_AT: i64 = 1_797_872_400;

pub fn check_public_input() {
    let cases: [(&str, &[u8], usize); 3] = [
        ("x509", PUBLIC_CERTIFICATE, ds_pki::MAX_BUNDLE),
        (
            "ssh",
            include_bytes!("../../../../fixtures/ssh-public-v1.txt"),
            ds_pki::ssh::MAX_INPUT,
        ),
        (
            "openpgp",
            include_bytes!("../../../../fixtures/openpgp-public-v1.asc"),
            ds_pki::openpgp::MAX_INPUT,
        ),
    ];
    for (kind, input, limit) in cases {
        let run = |mode, bytes: &[u8]| run_pipe_worker(&["--public-input", kind, mode], bytes);
        let healthy = run("control", input);
        assert!(!healthy.is_empty(), "{kind}");
        assert_eq!(run("pressure", input), healthy, "{kind}");
        let mut padded = input.to_vec();
        padded.resize(limit, b'\n');
        if kind == "x509" {
            assert_eq!(run("control", &padded), healthy);
        }
        assert!(run("pressure", &padded).is_empty(), "{kind}");
        padded.push(b'\n');
        assert!(run("control", &padded).is_empty(), "{kind}");
    }
    check_recorded_certificate();
}

pub fn public_input_worker() {
    use ds_domain::ssh::InputKind;
    const AT: &str = "2026-12-21T17:00:00Z";
    let mut args = std::env::args().skip(2);
    let kind = args.next().unwrap();
    let limit = match kind.as_str() {
        "x509" => ds_pki::MAX_BUNDLE,
        "ssh" => ds_pki::ssh::MAX_INPUT,
        "openpgp" => ds_pki::openpgp::MAX_INPUT,
        _ => panic!("unknown public input case"),
    };
    let pressure = args.next().as_deref() == Some("pressure");
    let guard = ds_isolation::OfflineGuard::enter().unwrap();
    let pipe = guard.restrict_to_snapshot_pipe().unwrap();
    let held = pressure.then(|| hold_input_memory(limit));
    let output = match kind.as_str() {
        "x509" => ds_pki::inspect_synthetic_snapshot_pipe(pipe, EVALUATED_AT)
            .and_then(|snapshot| snapshot.encode()),
        "ssh" => ds_pki::ssh::inspect_pipe(pipe, InputKind::AuthorizedKeys, AT)
            .and_then(|snapshot| snapshot.encode()),
        "openpgp" => ds_pki::openpgp::inspect_pipe(pipe, AT).and_then(|snapshot| snapshot.encode()),
        _ => unreachable!(),
    };
    drop(held);
    if let Some(output) = output {
        std::io::stdout().write_all(&output).unwrap();
    }
}

fn check_recorded_certificate() {
    use ds_isolation::{FileVersion, OfflineGuard};

    let exe = std::env::current_exe().unwrap();
    let root = exe
        .parent()
        .unwrap()
        .join(format!("ds-cert-pressure-{}", process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let file = root.join("certificate.pem");
    let mut padded = PUBLIC_CERTIFICATE.to_vec();
    padded.resize(ds_pki::MAX_BUNDLE, b'\n');
    fs::write(&file, padded).unwrap();
    let guard = OfflineGuard::enter().unwrap();
    let version = guard
        .inspect_local_file_version(&file, ds_pki::MAX_BUNDLE)
        .unwrap();
    let path = file.to_str().unwrap();
    let run = |mode| {
        run_worker(&["--recorded-public-input", path, mode], |pipe| {
            if let Err(error) =
                FileVersion::write_selection_to(std::slice::from_ref(&version), pipe)
            {
                assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
            }
        })
    };
    let control = run("control");
    let pressure = run("pressure");
    fs::remove_dir_all(&root).unwrap();
    assert!(!control.is_empty());
    assert!(pressure.is_empty());
}

pub fn recorded_public_worker() {
    let mut args = std::env::args_os().skip(2);
    let file = PathBuf::from(args.next().unwrap());
    let pressure = args.next().is_some_and(|mode| mode == "pressure");
    let guard = ds_isolation::OfflineGuard::enter().unwrap();
    guard.require_snapshot_output().unwrap();
    let selection = guard
        .restrict_to_versioned_local_files(&[file], ds_pki::MAX_BUNDLE)
        .unwrap();
    let held = pressure.then(|| hold_input_memory(ds_pki::MAX_BUNDLE));
    let result = ds_pki::inspect_recorded_certificates(selection, EVALUATED_AT);
    drop(held);
    if let Some(result) = result {
        serde_json::to_writer(std::io::stdout().lock(), &result).unwrap();
    }
}
