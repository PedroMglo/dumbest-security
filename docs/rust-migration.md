# Native migration and local verification

Use an unprivileged user on trusted local Linux x86_64. The workspace requires Rust stable (minimum 1.89), Cargo, rustfmt, Clippy, a native linker, pkg-config, OpenSSL development headers for bundled SQLCipher and recent libseccomp development files. Pre-provision and verify the locked crates. Keep the checkout and all data off synchronized or remote storage. Automated regression tests use synthetic fixtures. Owner-authorized real-data validation stays local under the same isolation and storage checks. No hosted CI.

The workspace Cargo configuration supplies `LIBSQLITE3_FLAGS=SQLITE_OMIT_WAL`.
Persistent catalogs support rollback journals only and check that native compile
option before opening a catalog or reading its key. Builds made by an embedding
workspace must supply the same option. An override that restores WAL causes
persistent catalog access to fail closed. The native engine is SQLCipher 4.21.0
with SQLite 3.54.1; persistent access checks both versions before reading keys.
The [dependency upgrade](validation.md#upgrade-the-native-sqlcipher-source)
resolves the earlier lockfile advisory while retaining WAL exclusion.

```sh
cargo fmt --all -- --check
cargo check --workspace --offline --locked --all-targets
cargo test --workspace --offline --locked
cargo clippy --workspace --offline --locked --all-targets -- -D warnings
cargo bench --offline --locked -p ds-discovery --bench inventory
cargo bench --offline --locked -p ds-discovery --bench formats
cargo bench --offline --locked -p ds-sdk --bench queries
```

## Build with the verified native SQLCipher source

The locked `rusqlite 0.44.0` and `libsqlite3-sys 0.41.0` select `sqlcipher-src 421.0.0+sqlcipher-4.21.0-sqlite-3.54.1-libtomcrypt-1.18.2` on this native target. That source includes the wide-offset integrity-check correction previously carried by the project. The historical 4.14.0 patch is retained as evidence and is not applied to the current source.

Use the pre-provisioned Cargo source verified against the lockfile. The selector checks the exact source-package path, amalgamation and header digests, copies them into a private build directory and verifies those inputs again before native compilation. It does not modify the amalgamation.

```sh
set -eu
umask 077
original=$(find "${CARGO_HOME:-$HOME/.cargo}/registry/src" \
  -path '*/sqlcipher-src-421.0.0+sqlcipher-4.21.0-sqlite-3.54.1-libtomcrypt-1.18.2/sqlcipher/sqlcipher.c' -print -quit)
test -f "$original"
mkdir -p .build
work=$(mktemp -d "$PWD/.build/sqlcipher-native.XXXXXX")
rustc --edition=2021 -D warnings tools/sqlcipher-cc.rs -o "$work/sqlcipher-cc"
"$work/sqlcipher-cc" --prepare "${original%/sqlcipher.c}" "$work"
CC="$work/sqlcipher-cc" DS_VERIFIED_SQLCIPHER_SOURCE="$work/sqlcipher.c" \
  cargo build --release --offline --locked -p dumbest-security
```

The selector uses `/usr/bin/gcc` by default. Set `DS_SQLCIPHER_NATIVE_CC` for another reviewed compiler that accepts `-ffile-prefix-map`. The [local preview recipe](local-preview.md#assemble-a-fresh-prefix) records the source profile and exact native source ID in the software inventory. Ordinary Cargo builds use the locked bundled source; the selector adds digest verification to packaged builds.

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

openat2 restricts each component and prevents descendant mount crossings, including bind mounts. statx checks the mount ID of each opened handle against the startup table. Explicit local mount roots remain selectable. Before publication the metadata scanner reopens visited directory names and explicitly selected regular files through the same mount policy. It also checks for mount table changes overlapping the requested scopes, including mounts placed over regular files. A change discards observations from the affected requested scope and makes coverage partial. An independently confirmed overlapping scope can still supply an observation and its file-version anchor for the same path. Directory iteration uses trusted procfs. Cancellation is cooperative. Output pipes and terminals require a trusted caller. Changes reversed between checks, reused mount IDs, a malicious host, remote backing and sync agents remain outside the guarantee.

The original Cloud environment returned ENOSYS for the Landlock ABI probe. Fedora reported ABI 11 and the scoped worker test exercised directory enumeration, sibling refusal, file read/write refusal and socket denial. The synthetic mount test exercises startup binds, late directory and regular-file binds, a read-only remount with the same mount ID, unrelated mount changes and a watched root detached after its first report. It also tests a covering mount on a watched file without a directory edit and binds over the synthetic worker's own procfs status, thread directory and descriptor directory. The live automount probe checks the guard with a Seccomp filter that traps path opening and metadata lookups. Its positive controls confirm that the filter catches both operations. A separate [RAM guest](#exercise-an-uncovered-automount) checks an uncovered mount with an observable activation. Broader resource exhaustion and independent confinement review remain release gates.

Run the mount test on Linux with unprivileged user namespaces and the local util-linux tools. The fixture supervisor uses a private user and mount namespace. The probe drops all capabilities before entering the scanner guard. Set `TMPDIR` to an existing private directory in the project on an allowlisted filesystem if the system temp directory is overmounted.

```sh
DS_BIND_MOUNT_TEST=1 cargo test --offline --locked -p ds-discovery --test scope
```

Run the lookup probe in a namespace with a known live automount. It reports the number of refused mountpoints.

```sh
cargo test --offline --locked -p ds-isolation --test kernel_guard -- --active-automount
```

Run the local reader cases separately to exercise paired files, version approvals, prefixes, tree changes and anonymous pipe limits with synthetic fixtures.

```sh
cargo test --offline --locked -p ds-isolation --test kernel_guard -- --local-reader-tests
cargo test --offline --locked -p ds-isolation --test snapshot_pipe
```

### Exercise an uncovered automount

Use the local Fedora x86-64 kernel with built-in `CONFIG_AUTOFS_FS`, `CONFIG_DEVTMPFS` and `CONFIG_TMPFS`. Build the standalone test with the project's offline toolchain and select a verified Linux x86-64 CLI from the same checkout. The guest uses a private RAM root, one virtual CPU and 384 MiB of memory. QEMU attaches no network interface, host directory or disk. The guest shuts down after confirming that the guard and CLI left the automount notification pipe empty and that a plain lookup sent a protocol 5 request for the synthetic child.

```bash
set -euo pipefail
umask 077
cli=/ABS/VERIFIED-PREVIEW/bin/dumbest-security
area="$(mktemp -d "$PWD/.build/automount-vm.XXXXXX")"
mkdir -p "$area/root/lib64"
cargo test --offline --locked -p ds-isolation --test kernel_guard --no-run \
  --message-format=json > "$area/build.jsonl"
guard="$(jq -er 'select(.reason=="compiler-artifact" and .target.name=="kernel_guard" and .executable!=null)|.executable' "$area/build.jsonl")"
install -m 755 "$guard" "$area/root/init"
install -m 755 "$cli" "$area/root/dumbest-security"
touch "$area/root/.ds-isolation-test-guest"
for executable in "$guard" "$cli"; do ldd "$executable"; done |
  awk '$2=="=>" && $3~/^\/lib64\// {print $3} $1~/^\/lib64\// {print $1}' |
  sort -u > "$area/libraries"
while IFS= read -r library; do
  install -m 755 "$library" "$area/root/lib64"
done < "$area/libraries"
(cd "$area/root" && find . -print0 | cpio --null -o -H newc --owner=0:0) |
  gzip -n > "$area/guest.cpio.gz"
kernel="/usr/lib/modules/$(uname -r)/vmlinuz"
timeout 65s qemu-system-x86_64 -accel tcg,thread=single -machine q35 -m 384 -smp 1 \
  -nodefaults -display none -monitor none -serial stdio -nic none -no-reboot \
  -kernel "$kernel" -initrd "$area/guest.cpio.gz" \
  -append 'console=ttyS0 rdinit=/init rootfstype=tmpfs loglevel=3 panic=-1 -- --guest-uncovered-automount' \
  </dev/null > "$area/guest.log" 2>&1
rg -F 'Uncovered autofs: guard and scanner refused without notification; control triggered protocol 5' "$area/guest.log"
```

### Recover after a virtual disk power cut

Build `guest_catalog_interruption` with `cargo test --offline --locked -p dumbest-security --test guest_catalog_interruption --no-run --message-format=json`. Follow the [RAM guest staging](#exercise-an-uncovered-automount) recipe with that test executable as `root/init` and `root/.ds-catalog-interruption` as the marker. Stage the verified CLI and its shared libraries as in that recipe. Use a local kernel with built-in Btrfs, cgroup v2 and VirtIO block support. Keep the image and serial logs in the private project build directory. The experiment cuts power to the guest with one fresh regular-file disk image and exercises SQLCipher recovery on Btrfs. Host storage and hardware power-loss testing require separate validation.

In the Bash session used for staging, run the following against the same `area` and `kernel`. The first cut occurs with the writer and its isolated child frozen, a rollback journal present, and no success receipt. The second follows publication and verification of the recovered copy and a new archive write. On the final boot, the committed and replacement archives reopen after the loss of their synthetic source directories.

```bash
disk="$area/catalog-fixture.btrfs"
test ! -e "$disk"
truncate -s 384M "$disk"
mkfs.btrfs --quiet "$disk"
drive="file=$disk,if=virtio,format=raw,cache=writethrough,bps_wr=2097152"
qemu=(/usr/bin/qemu-system-x86_64 -accel tcg,thread=multi -machine q35 -m 512 -smp 2
  -nodefaults -display none -monitor none -serial stdio -nic none -no-reboot
  -kernel "$kernel" -initrd "$area/guest.cpio.gz" -drive "$drive")
bootargs='console=ttyS0 rdinit=/init rootfstype=tmpfs loglevel=3 panic=-1 --'

cut_guest() {
  local phase="$1" log="$2" marker="$3" vm deadline code=0
  "${qemu[@]}" -append "$bootargs $phase" </dev/null > "$log" 2>&1 &
  vm=$!
  trap 'kill "$vm" 2>/dev/null || true' EXIT
  deadline=$((SECONDS+90))
  until grep -Fq "$marker" "$log"; do
    if ! kill -0 "$vm" 2>/dev/null || (( SECONDS >= deadline )); then
      tail -60 "$log"
      exit 1
    fi
    sleep .05
  done
  readlink "/proc/$vm/exe" | grep -Fxq /usr/bin/qemu-system-x86_64
  grep -Fxq -- "$drive" < <(tr '\0' '\n' < "/proc/$vm/cmdline")
  kill -KILL "$vm"
  wait "$vm" || code=$?
  trap - EXIT
  test "$code" -eq 137
}

cut_guest --guest-seed-sync "$area/seed.log" 'CATALOG WRITER FROZEN WITH JOURNAL AND NO RECEIPT'
cut_guest --guest-recover-and-hold "$area/recover.log" 'RECOVERED CATALOG PUBLISHED AND VERIFIED WITHOUT GUEST SHUTDOWN'
timeout 90s "${qemu[@]}" -append "$bootargs --guest-verify-recovered" \
  </dev/null > "$area/verify-after-cut.log" 2>&1
grep -F 'PUBLISHED RECOVERY SURVIVED A SECOND VIRTUAL POWER CUT' "$area/verify-after-cut.log"
```

For the buffered-write case, start with another empty fixture image and use `--guest-seed`. After the first cut, boot with `--guest-recover` and check for `CATALOG RECOVERY VERIFIED AFTER VIRTUAL POWER CUT`. The synchronous variant requires main-file modifications to survive the first cut. The buffered variant permits the database file to reopen at the earlier state with its journal still present.

## Worker readiness probe

Run `target/debug/dumbest-security doctor` in a disposable process. The guard must first accept the descriptor set and unprivileged process, install Seccomp, then apply an empty Landlock filesystem ruleset (ABI 3 or newer). Success requires an actual directory open changing to EACCES and an IPv4 socket creation returning EPERM. A refusal exits 1. This covers one open and one socket probe. Production sign-off also requires the filesystem, descriptor and content-worker checks. The `scan` command uses metadata. Explicit synthetic content commands use separate sealed workers. Startup refuses named FIFOs and nonterminal devices other than /dev/null. Anonymous pipes and terminals require a trusted launcher.

For the encrypted catalog cases, run `dumbest-security init-key --check ABS_KEY_DIR` with an empty private directory in the same execution environment as the tests. This exercises the key-creation scope and reports a fixed diagnostic. An unmapped owner on a path ancestor can produce `untrusted_ancestor_owner` in a user namespace. The scan integration fixtures report the key-scope result when key initialization fails. Use a normal unprivileged local session and a directory chain with trusted owners for the native acceptance run.

## Optional scale benchmark

`cargo bench --offline --locked -p ds-discovery --bench scale` creates 10,000 synthetic empty files. Set `DS_SCALE=100000` or `DS_SCALE=1000000` for larger tiers only when the private checkout filesystem has sufficient free space and inodes. The largest tier requires over a million free inodes. Each 1,000-file group has ten JSON names. Creation and cleanup are outside scan timing. The benchmark runs registry 3 and the default registry 5 across the same groups. It assigns groups to disjoint scopes that fit each registry's candidate count and verifies a portable round trip per scope. The largest tier also verifies partial coverage at the entry limit using one registry 3 scan. The benchmark removes its fixture directory on normal exit.
