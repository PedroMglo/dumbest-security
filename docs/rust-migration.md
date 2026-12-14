# Native migration and local verification

Use an unprivileged user on trusted local Linux x86_64. The workspace requires Rust stable (declared minimum 1.85), Cargo, rustfmt, Clippy, a native linker, pkg-config, OpenSSL development headers for bundled SQLCipher and recent libseccomp development files. Pre-provision and verify the locked crates. Keep the checkout and all data off synchronized or remote storage. Use only synthetic fixtures. No hosted CI.

```sh
cargo fmt --all -- --check
cargo check --workspace --offline --locked --all-targets
cargo test --workspace --offline --locked
cargo clippy --workspace --offline --locked --all-targets -- -D warnings
cargo bench --offline --locked -p ds-discovery --bench inventory
cargo bench --offline --locked -p ds-discovery --bench formats
cargo bench --offline --locked -p ds-sdk --bench queries
```

## Parity with the retired Python preview

The prior implementation remains available in Git history at 6300bc2. The following Rust suites passed before removal.

| Legacy behavior | Rust regression coverage |
| --- | --- |
| Local mount allowlist, remote ancestor, escaped names, malformed mountinfo, missing enforcement | ds-isolation unit tests. libseccomp is a required dynamic dependency. An unknown mandatory rule fails filter construction. |
| Socket families, socketpair, inherited socket, exec | kernel_guard checks the kernel filter count increases, refusal of extra descriptors, EPERM before and after exec and io_uring denial. It separately exercises a stricter computation-only filter. |
| Explicit files, directories, duplicates, hardlinks, symlinks, ancestor links, FIFO, permission errors, missing and forbidden paths, invalid limits, cancellation | CLI scan tests and standalone scope test. The scope test replaces a directory after opening it. The standalone guard test raises SIGINT. |
| Classification, sorted inventory, plan and canary | ds-discovery and CLI tests. Report v2 uses reversible path_hex and enumerated profiles, with more specific SSH and configuration classifications. No parent traversal, implicit home expansion or empty targets. |
| Draft 2020-12 schema, golden fixture, evidence references, required confidence and raw-field rejection | ds-domain contract and semantic tests, including date-time format validation. JSON Schema is a test dependency with external retrieval features disabled. |

## Boundaries still requiring review

openat2 restricts each component and prevents descendant mount crossings, including bind mounts. statx checks the mount ID of each opened handle against the startup table. Explicit local mount roots remain selectable. A pinned directory can be moved during traversal. A privileged concurrent remount, reused mount ID, malicious host, remote backing or a sync agent remains outside the guarantee. Directory iteration uses trusted procfs. Cancellation is cooperative. Output pipes and terminals require a trusted caller. This does not constitute a complete filesystem sandbox.

The original Cloud environment returned ENOSYS for the Landlock ABI probe. Fedora reported ABI 11 and the scoped worker test exercised directory enumeration, sibling refusal, file read/write refusal and socket denial. Concurrent bind mounts, automounts, resource exhaustion and independent confinement review remain release gates. Content scanning of user files remains disabled.

## Worker readiness probe

Run `target/debug/dumbest-security doctor` in a disposable process. The guard must first accept the descriptor set and unprivileged process, install Seccomp, then apply an empty Landlock filesystem ruleset (ABI 3 or newer). Success requires an actual directory open changing to EACCES and an IPv4 socket creation returning EPERM. A refusal exits 1. This covers one open and one socket probe. It does not certify mount safety, metadata confidentiality, content processing or all Landlock rights. The CLI has no content mode, even after a successful probe. Named FIFOs and nonterminal devices other than /dev/null are refused at startup. Anonymous pipes and terminal destinations still require a trusted launcher.

## Optional scale benchmark

`cargo bench --offline --locked -p ds-discovery --bench scale` creates 10,000 synthetic empty files. Set `DS_SCALE=100000` or `DS_SCALE=1000000` for larger tiers only when the private checkout filesystem has sufficient free space and inodes. The largest tier requires over a million free inodes. Each 1,000-file group has ten JSON names. Creation and cleanup are outside scan timing. The largest run splits the inputs into two disjoint sets of 500 directories and validates both projections, then requests all directories together to verify partial coverage at the normal entry limit. The benchmark removes its own generated fixture directory on normal exit.
