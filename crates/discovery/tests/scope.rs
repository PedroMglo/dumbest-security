#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "scope/mounts.rs"]
mod mounts;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use ds_discovery::{
        scan_with_file_objects, scan_with_progress, Limits, ScanStop, VerificationProgress,
    };
    use ds_domain::{path_hex, SkipReason};
    use std::{
        fs,
        os::unix::fs::{symlink, DirBuilderExt, MetadataExt},
        sync::atomic::AtomicBool,
    };
    if mounts::run() {
        return;
    }
    let guard = ds_isolation::OfflineGuard::enter().unwrap();
    let root = std::env::temp_dir().join(format!("ds-scope-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let original = root.join("scope");
    let other = root.join("unrelated");
    fs::create_dir(&original).unwrap();
    fs::create_dir(&other).unwrap();
    fs::write(original.join("sample.env"), b"a").unwrap();
    fs::write(other.join("sample.env"), b"other").unwrap();
    let pinned = guard.target(&original).unwrap();
    fs::rename(&original, root.join("renamed")).unwrap();
    symlink(&other, &original).unwrap();
    let replaced = original.join("sample.env");
    assert_eq!(
        guard
            .child(&pinned, &replaced)
            .unwrap()
            .metadata()
            .unwrap()
            .len(),
        1
    );
    assert!(guard.target(&replaced).is_err());
    let mut stopped_by = None;
    let cancelled = scan_with_progress(
        &guard,
        &[original],
        true,
        Limits::default(),
        &AtomicBool::new(true),
        &mut |event| stopped_by = event.stopped_by,
    )
    .unwrap();
    assert_eq!(cancelled.visited, 0);
    assert_eq!(cancelled.skipped[&SkipReason::Cancelled], 1);
    assert_eq!(stopped_by, Some(ScanStop::Cancelled));
    assert!(!cancelled.complete_within_requested_scope);
    let deadline = scan_with_progress(
        &guard,
        std::slice::from_ref(&other),
        true,
        Limits {
            time: std::time::Duration::from_millis(5),
            ..Limits::default()
        },
        &AtomicBool::new(false),
        &mut |event| {
            if event.finished {
                stopped_by = event.stopped_by;
            } else {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        },
    )
    .unwrap();
    assert_eq!(deadline.skipped[&SkipReason::BudgetExhausted], 1);
    assert_eq!(stopped_by, Some(ScanStop::Deadline));
    // Drive a deterministic rename while the directory stream is open.
    for replace in [true, false] {
        let path = root.join(if replace { "swapped" } else { "modified" });
        fs::create_dir(&path).unwrap();
        for n in 0..300 {
            fs::File::create_new(path.join(format!("{n}.env"))).unwrap();
        }
        let mut changed = false;
        let mut final_event = None;
        let result = ds_discovery::scan_with_progress(
            &guard,
            std::slice::from_ref(&path),
            true,
            Limits::default(),
            &AtomicBool::new(false),
            &mut |p| {
                if p.finished {
                    final_event = Some(p);
                }
                if p.visited == 256 && !p.finished {
                    assert!(p.candidates > 0);
                    if replace {
                        fs::rename(&path, root.join("detached")).unwrap();
                        fs::create_dir(&path).unwrap();
                    } else {
                        // A change in the directory mode updates ctime.
                        use std::os::unix::fs::PermissionsExt;
                        std::thread::sleep(std::time::Duration::from_millis(20));
                        fs::set_permissions(&path, fs::Permissions::from_mode(0o500)).unwrap();
                    }
                    changed = true;
                }
            },
        )
        .unwrap();
        assert!(changed && result.structurally_valid());
        assert!(!result.complete_within_requested_scope && result.candidates.is_empty());
        assert_eq!(result.skipped[&SkipReason::ChangedDuringScan], 1);
        let final_event = final_event.unwrap();
        assert_eq!(final_event.stopped_by, Some(ScanStop::ScopeChanged));
        assert_eq!(
            final_event.verification,
            Some(VerificationProgress {
                rejected_scopes: 0,
                discarded_candidates: 300,
                rejected_subtrees: 0,
            })
        );
        if !replace {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    // Both earlier scopes have finished when the last scope reaches its
    // progress callback. Confirm their bindings even when the last scope hits a limit.
    let first = root.join("a-single.env");
    let middle = root.join("b-tree");
    let nested = middle.join("nested");
    let branch = nested.join("branch");
    let child = branch.join("child");
    let last = root.join("z-tree");
    fs::write(&first, b"synthetic first file").unwrap();
    for path in [&middle, &nested, &branch, &child, &last] {
        fs::create_dir(path).unwrap();
    }
    let exact = branch.join("exact.env");
    let orphan = child.join("orphan.env");
    let stable = middle.join("stable.env");
    for path in [&exact, &orphan, &stable] {
        fs::File::create_new(path).unwrap();
    }
    for n in 0..300 {
        fs::File::create_new(last.join(format!("{n:03}.env"))).unwrap();
    }
    let mut changed = false;
    let mut final_event = None;
    let (result, objects) = scan_with_file_objects(
        &guard,
        &[first.clone(), middle, nested, exact.clone(), last],
        true,
        Limits {
            candidates: 300,
            ..Limits::default()
        },
        &AtomicBool::new(false),
        &mut |p| {
            if p.finished {
                final_event = Some(p);
            }
            if p.visited == 256 && !p.finished {
                fs::rename(&first, root.join("prior-file")).unwrap();
                fs::write(&first, b"synthetic replacement").unwrap();
                fs::File::create_new(branch.join("later.env")).unwrap();
                changed = true;
            }
        },
    )
    .unwrap();
    assert!(changed && result.structurally_valid());
    assert!(!result.complete_within_requested_scope);
    assert_eq!(result.skipped[&SkipReason::ChangedDuringScan], 3);
    assert_eq!(result.skipped[&SkipReason::BudgetExhausted], 1);
    assert_eq!(result.candidates.len(), 298);
    assert_eq!(result.regular_file_visits, 304);
    assert_eq!(objects.len(), result.candidates.len());
    for retained in [&exact, &stable] {
        let id = path_hex(retained.as_os_str().as_encoded_bytes());
        let (_, object) = result
            .candidates
            .iter()
            .zip(&objects)
            .find(|(entry, _)| entry.path_hex == id)
            .expect("expected a verified file");
        if let Some(object) = object {
            assert_eq!(object.inode, fs::metadata(retained).unwrap().ino());
        } else {
            assert_ne!(
                std::env::var_os("DS_MOVE_EVIDENCE_TEST").as_deref(),
                Some("1".as_ref()),
                "expected a version anchor for the verified file"
            );
        }
    }
    for removed in [&first, &orphan] {
        let id = path_hex(removed.as_os_str().as_encoded_bytes());
        assert!(result.candidates.iter().all(|entry| entry.path_hex != id));
    }
    let final_event = final_event.unwrap();
    assert_eq!(final_event.candidates, 298);
    assert_eq!(final_event.stopped_by, Some(ScanStop::CandidateLimit));
    assert_eq!(
        serde_json::to_value(final_event).unwrap()["verification"],
        serde_json::json!({"rejected_scopes": 1, "rejected_subtrees": 2, "discarded_candidates": 2})
    );
    overlapping_scopes(&guard, &root);
    in_place_version_change(&guard, &root);
    compact_summary_counts_long_paths(&guard, &root);
    fs::remove_dir_all(&root).unwrap();
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn compact_summary_counts_long_paths(guard: &ds_isolation::OfflineGuard, root: &std::path::Path) {
    use ds_discovery::{
        scan_coverage, scan_summary_with_options, scan_with_options, ScanOptions, ScanStop,
        SummaryProfiles,
    };
    use ds_domain::{snapshot::Profile, SkipReason};
    use std::{fs, sync::atomic::AtomicBool};

    let changing = root.join("a-summary-changing");
    let large = root.join("z-summary-large");
    let mut parent = large.clone();
    for _ in 0..14 {
        parent.push("x".repeat(230));
    }
    fs::create_dir_all(&parent).unwrap();
    fs::create_dir(&changing).unwrap();
    let exact = changing.join("stable.env");
    fs::File::create_new(&exact).unwrap();
    fs::File::create_new(changing.join("discarded.env")).unwrap();
    for n in 0..3000 {
        fs::File::create_new(parent.join(format!("{n:04}.unknown"))).unwrap();
    }
    let targets = [changing.clone(), exact, large, parent.join("0000.unknown")];
    let options = ScanOptions {
        recursive: true,
        limits: Default::default(),
        registry: Default::default(),
    };
    let cancel = AtomicBool::new(false);
    let mut full_stop = None;
    let full = scan_with_options(guard, &targets, options, &cancel, &mut |event| {
        if event.finished {
            full_stop = event.stopped_by;
        }
    })
    .unwrap();
    assert_eq!(full_stop, Some(ScanStop::PathByteLimit));
    assert!(full.candidates.len() < 3000);

    let (summary, _) = scan_coverage(
        guard,
        &targets,
        options,
        SummaryProfiles {
            filenames: true,
            symlinks: false,
        },
        &cancel,
        &mut |event| {
            if event.visited == 256 && !event.finished {
                fs::File::create_new(changing.join("added.unknown")).unwrap();
            }
        },
    )
    .unwrap();
    assert_eq!(summary.regular_file_visits, 3004);
    assert_eq!(summary.unique_candidates, 3001);
    assert_eq!(summary.unprofiled_candidates, Some(3000));
    assert_eq!(summary.skipped[&SkipReason::ChangedDuringScan], 1);
    assert_eq!(
        summary.filename_profiles.unwrap(),
        [(Profile::Dotenv, 1), (Profile::UnprofiledFile, 3000)].into()
    );
    let summary =
        scan_summary_with_options(guard, &targets, options, &cancel, &mut |_| {}).unwrap();
    assert!(summary.complete_within_requested_scope);
    assert_eq!(summary.unique_candidates, 3003);
    assert_eq!(summary.unprofiled_candidates, Some(3001));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn in_place_version_change(guard: &ds_isolation::OfflineGuard, root: &std::path::Path) {
    use ds_discovery::{scan_with_file_objects, Limits};
    use ds_domain::{path_hex, SkipReason};
    use std::{
        ffi::OsString,
        fs,
        os::unix::{ffi::OsStringExt, fs::MetadataExt},
        sync::atomic::AtomicBool,
        time::Duration,
    };

    let subject = root.join("a-version");
    let progress = root.join("z-version-progress");
    fs::create_dir(&subject).unwrap();
    fs::create_dir(&progress).unwrap();
    let changed = subject.join(OsString::from_vec(b"extensionless-\xff".to_vec()));
    let stable = subject.join("stable.env");
    fs::write(&changed, b"before").unwrap();
    fs::write(&stable, b"stable").unwrap();
    for n in 0..256 {
        fs::File::create_new(progress.join(format!("{n:03}.env"))).unwrap();
    }

    let unchanged = AtomicBool::new(false);
    let changed_id = path_hex(changed.as_os_str().as_encoded_bytes());
    let stable_id = path_hex(stable.as_os_str().as_encoded_bytes());
    let (observed, versions) = scan_with_file_objects(
        guard,
        std::slice::from_ref(&subject),
        true,
        Limits::default(),
        &unchanged,
        &mut |_| {},
    )
    .unwrap();
    assert!(observed.complete_within_requested_scope);
    let tracked = observed
        .candidates
        .iter()
        .zip(versions)
        .any(|(file, version)| file.path_hex == changed_id && version.is_some());
    if !tracked {
        assert_ne!(
            std::env::var_os("DS_MOVE_EVIDENCE_TEST").as_deref(),
            Some("1".as_ref())
        );
        return;
    }

    let before = fs::metadata(&changed).unwrap();
    let directory = fs::metadata(&subject).unwrap();
    let mut modified = false;
    let mut verification = None;
    let (report, versions) = scan_with_file_objects(
        guard,
        &[subject.clone(), progress],
        true,
        Limits::default(),
        &unchanged,
        &mut |event| {
            if event.finished {
                verification = event.verification;
            }
            if event.visited == 256 && !event.finished {
                std::thread::sleep(Duration::from_millis(20));
                fs::write(&changed, b"edited").unwrap();
                fs::File::options()
                    .write(true)
                    .open(&changed)
                    .unwrap()
                    .set_modified(before.modified().unwrap())
                    .unwrap();
                modified = true;
            }
        },
    )
    .unwrap();
    let after = fs::metadata(&changed).unwrap();
    let after_directory = fs::metadata(&subject).unwrap();
    assert!(modified);
    assert_eq!(before.ino(), after.ino());
    assert_eq!(before.len(), after.len());
    assert_eq!(before.modified().unwrap(), after.modified().unwrap());
    assert_ne!(
        (before.ctime(), before.ctime_nsec()),
        (after.ctime(), after.ctime_nsec())
    );
    assert_eq!(
        (directory.ctime(), directory.ctime_nsec()),
        (after_directory.ctime(), after_directory.ctime_nsec())
    );
    assert!(report.structurally_valid() && !report.complete_within_requested_scope);
    assert_eq!(report.skipped[&SkipReason::ChangedDuringScan], 1);
    assert_eq!(report.regular_file_visits, 258);
    assert_eq!(report.candidates.len(), 257);
    assert_eq!(report.candidates.len(), versions.len());
    let verification = verification.unwrap();
    assert_eq!(verification.discarded_candidates, 1);
    assert_eq!(verification.rejected_scopes, 0);
    assert!(report
        .candidates
        .iter()
        .all(|candidate| candidate.path_hex != changed_id));
    assert!(report
        .candidates
        .iter()
        .zip(versions)
        .any(|(file, version)| { file.path_hex == stable_id && version.is_some() }));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn overlapping_scopes(guard: &ds_isolation::OfflineGuard, root: &std::path::Path) {
    use ds_discovery::{scan_with_file_objects, Limits};
    use ds_domain::{path_hex, Evidence, SkipReason};
    use std::{fs, os::unix::fs::MetadataExt, sync::atomic::AtomicBool};

    for replacements in 0..=2 {
        let scope = root.join(format!("overlap-{replacements}"));
        let signal = root.join(format!("z-progress-{replacements}"));
        fs::create_dir(&scope).unwrap();
        fs::create_dir(&signal).unwrap();
        let selected = scope.join("extensionless");
        fs::write(&selected, b"old").unwrap();
        for n in 0..254 {
            fs::File::create_new(scope.join(format!("{n:03}.env"))).unwrap();
        }
        for n in 0..256 {
            fs::File::create_new(signal.join(format!("{n:03}.env"))).unwrap();
        }
        let limits = Limits {
            candidates: 511,
            ..Default::default()
        };
        let mut verification = None;
        let (report, objects) = scan_with_file_objects(
            guard,
            &[signal, selected.clone(), scope],
            true,
            limits,
            &AtomicBool::new(false),
            &mut |progress| {
                if progress.finished {
                    verification = progress.verification;
                }
                if !progress.finished {
                    let replacement = match progress.visited {
                        256 if replacements >= 1 => Some(1),
                        512 if replacements == 2 => Some(2),
                        _ => None,
                    };
                    if let Some(replacement) = replacement {
                        let prior = root.join(format!("prior-{replacements}-{replacement}"));
                        fs::rename(&selected, prior).unwrap();
                        fs::write(&selected, b"replacement").unwrap();
                    }
                }
            },
        )
        .unwrap();
        assert!(report.structurally_valid());
        assert_eq!(report.regular_file_visits, 512);
        assert_eq!(report.unmatched_regular_file_visits, 2);
        assert_eq!(report.complete_within_requested_scope, replacements == 0);
        assert_eq!(
            report
                .skipped
                .get(&SkipReason::ChangedDuringScan)
                .copied()
                .unwrap_or(0),
            replacements
        );
        assert_eq!(
            report.candidates.len(),
            [511, 257, 256][replacements as usize]
        );
        assert_eq!(objects.len(), report.candidates.len());
        if replacements == 0 {
            assert!(verification.is_none());
        } else {
            let verification = verification.unwrap();
            assert_eq!(verification.rejected_scopes, replacements as usize);
            assert_eq!(
                verification.discarded_candidates,
                511 - report.candidates.len()
            );
        }
        let selected_hex = path_hex(selected.as_os_str().as_encoded_bytes());
        let entry = report
            .candidates
            .iter()
            .zip(objects)
            .find(|(candidate, _)| candidate.path_hex == selected_hex);
        if replacements == 2 {
            assert!(entry.is_none());
        } else {
            let (candidate, version) = entry.unwrap();
            let metadata = fs::metadata(&selected).unwrap();
            assert_eq!(candidate.size_bytes, metadata.len());
            assert_eq!(candidate.evidence, Evidence::MetadataOnly);
            if std::env::var_os("DS_MOVE_EVIDENCE_TEST").as_deref() == Some("1".as_ref()) {
                let version = version
                    .as_ref()
                    .expect("expected the selected file's version anchor");
                assert_eq!(version.inode, metadata.ino());
                assert_eq!(version.device, metadata.dev());
                assert_eq!(
                    version.changed,
                    Some((metadata.ctime(), metadata.ctime_nsec() as u32))
                );
            }
        }
    }
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    assert!(ds_isolation::OfflineGuard::enter().is_err());
}
