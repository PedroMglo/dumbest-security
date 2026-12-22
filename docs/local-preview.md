# Build and verify a local preview

The local preview targets Linux x86_64. Use a pre-provisioned toolchain, a trusted checkout and a private project prefix. The validated Fedora build uses SQLCipher with OpenSSL, libseccomp and the native Wayland desktop. Use the existing [offline build setup](rust-migration.md) and synthetic fixtures.

## Assemble a fresh prefix

Build the CLI, desktop and local PostgreSQL broker with one feature set. The compiler flags give the workspace, Cargo cache and build output stable virtual paths in embedded source locations. The release build strips symbols at link time. The broker in this build speaks over a checked Unix socket.

~~~sh
set -euo pipefail
umask 077
export LC_ALL=C TZ=UTC CARGO_INCREMENTAL=0
export CARGO_PROFILE_RELEASE_STRIP=symbols
source_root="$(pwd -P)"
cargo_cache_root="$(realpath -e "${CARGO_HOME:-$HOME/.cargo}")"
target_root="$(realpath -m "${CARGO_TARGET_DIR:-$source_root/target}")"
printf -v CARGO_ENCODED_RUSTFLAGS '%s\x1f%s\x1f%s' \
  "--remap-path-prefix=$source_root=/build/dumbest-security" \
  "--remap-path-prefix=$cargo_cache_root=/build/cargo" \
  "--remap-path-prefix=$target_root=/build/target"
printf -v CFLAGS '%q %q %q' \
  "-ffile-prefix-map=$source_root=/build/dumbest-security" \
  "-ffile-prefix-map=$cargo_cache_root=/build/cargo" \
  "-ffile-prefix-map=$target_root=/build/target"
export CARGO_ENCODED_RUSTFLAGS CFLAGS
mkdir -p .build dist
evidence="$(mktemp -d "$PWD/dist/build-evidence.XXXXXX")"
sqlcipher_build="$(mktemp -d "$PWD/.build/sqlcipher-preview.XXXXXX")"
sqlcipher_original="$(find "$cargo_cache_root/registry/src" \
  -path '*/sqlcipher-src-421.0.0+sqlcipher-4.21.0-sqlite-3.54.1-libtomcrypt-1.18.2/sqlcipher/sqlcipher.c' -print -quit)"
test -f "$sqlcipher_original"
rustc --edition=2021 -D warnings tools/sqlcipher-cc.rs -o "$sqlcipher_build/sqlcipher-cc"
"$sqlcipher_build/sqlcipher-cc" --prepare "${sqlcipher_original%/sqlcipher.c}" "$sqlcipher_build"
CC="$sqlcipher_build/sqlcipher-cc" DS_VERIFIED_SQLCIPHER_SOURCE="$sqlcipher_build/sqlcipher.c" \
  cargo build --release --bins --offline --locked \
  -p dumbest-security -p ds-desktop -p ds-pg-store --features ds-desktop/native-window \
  --message-format=json > "$evidence/build.jsonl"
cargo metadata --offline --locked --format-version 1 \
  --filter-platform x86_64-unknown-linux-gnu --features ds-desktop/native-window \
  > "$evidence/metadata.json"

build_dir="$target_root/release"
prefix="$(mktemp -d "$PWD/dist/local-preview.XXXXXX")"
for binary in dumbest-security dumbest-security-desktop ds-pg-store; do
  install -Dm755 "$build_dir/$binary" "$prefix/bin/$binary"
done
install -Dm644 crates/desktop/assets/org.dumbestsecurity.Desktop.desktop \
  "$prefix/share/applications/org.dumbestsecurity.Desktop.desktop"
share="$prefix/share/dumbest-security"
install -d "$share/migrations/postgres"
install -m644 SECURITY.md Cargo.lock tools/sqlcipher-build-inputs.rs "$share"
install -m644 migrations/postgres/*.sql "$share/migrations/postgres"
~~~

The desktop entry resolves the executable on the session's `PATH`. To start the preview directly, use the installed binary from a trusted local Wayland session. Apply the PostgreSQL migrations separately only in a dedicated synthetic database. [Broker setup](postgres.md#reproduce-the-integration-test)

## Verify the staged binaries

~~~sh
set -euo pipefail
"$prefix/bin/dumbest-security" doctor
"$prefix/bin/dumbest-security" scan --snapshot fixtures/graph-v1.json |
  "$prefix/bin/dumbest-security" from-snapshot overview
desktop-file-validate "$prefix/share/applications/org.dumbestsecurity.Desktop.desktop"
"$prefix/bin/dumbest-security-desktop" --demo
~~~

The readiness probe checks directory-open and socket denial. Use `readelf -d` to inspect native dependencies and verify that the executables have no RPATH or RUNPATH. Use `strings -a` to check that the staged executables contain none of the original workspace, Cargo cache and target paths.

## Record the software bill of materials

Generate the CycloneDX 1.6 inventory from the Cargo evidence for the staged binaries. This step uses `readelf` from the trusted local build environment.

~~~sh
cargo run --offline --locked -p ds-preview-sbom -- \
  "$evidence/metadata.json" "$evidence/build.jsonl" "$build_dir" "$prefix" \
  > "$share/sbom.cdx.json"
~~~

The inventory binds each staged executable to its compiler artifact and SHA-256 digest. It lists the Cargo packages observed in the build, their compiled features, the declared license text and the checksums of the locked registry archives. Edges between observed Cargo packages include normal and build dependencies. Procedural macros and other build inputs appear in the inventory as well.

Native entries record the direct ELF `NEEDED` library names for each executable and the Wayland keyboard library opened at runtime. The `sqlcipher-src` entry retains the registry archive checksum and adds the verified amalgamation and header digests, native source ID and staged source-profile digest. It records that WAL support is compiled out. The generator requires the reviewed profile, exact SQLCipher source ID, `HAS_CODEC` and `OMIT_WAL` in the staged CLI. SONAME entries describe runtime requirements. The system package versions and the transitive native library closure depend on the target host. PostgreSQL and the Wayland compositor run as separate services. Review native packages and redistribution terms before distribution.

## Archive the verified preview

Complete the staging directory before computing checksums. Keep the staging root at mode `0700` as created by `mktemp -d`. The archive preserves entry modes and uses sorted paths, fixed timestamps and numeric owners. If you choose a fixed staging path, create it with `mkdir -m 700` before installing files into it. Keep the archive with the build and verification records.

~~~sh
set -euo pipefail
(
  cd "$prefix"
  find bin share -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS
)
tar --format=gnu --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
  -C "$prefix" -cf - . | gzip -n > "$prefix.tar.gz"
~~~

For a preview exchanged with another operator, authenticate the archive before extraction. Verify the internal `SHA256SUMS` after extraction to check the staged files, including the SBOM and binaries.

## Compare independent builds

Record the reviewed source file manifest, the locked dependency inputs and the exact Rust compiler, Cargo, linker, native build dependencies and archive tool versions. Compare the source file contents before building. Use two target directories and a distinct source location for the second build. Apply the same virtual paths for the source root, Cargo cache and target directory in both builds. Produce the SBOM independently from each build's Cargo output and assemble each archive in its own clean prefix.

For this workspace, the source copy includes `Cargo.toml`, `Cargo.lock`, `.cargo/config.toml`, `SECURITY.md` and the reviewed files under `crates`, `fixtures`, `migrations` and `tools`. Enumerate those inputs independently of ignore rules, and exclude generated directories such as `target` and hidden PostgreSQL test clusters. The root ignore policy explicitly retains the Rust report module and the eleven synthetic KeePass containers required by the tests. Verify the source manifest against both directories before and after the second build.

If a build wrapper changes the working directory, pass `--manifest-path` explicitly to Cargo. Check `workspace_root` in `cargo metadata` and the workspace `manifest_path` entries in the compiler output. To prove Cargo compiled the relocated workspace, check that its compiler artifacts report `fresh: false`. Cargo can otherwise reuse cached artifacts when the source paths move and the copied timestamps remain the same.

~~~sh
cmp "$a/bin/dumbest-security" "$b/bin/dumbest-security"
cmp "$a/bin/dumbest-security-desktop" "$b/bin/dumbest-security-desktop"
cmp "$a/bin/ds-pg-store" "$b/bin/ds-pg-store"
cmp "$a/share/dumbest-security/sbom.cdx.json" "$b/share/dumbest-security/sbom.cdx.json"
cmp "$a/SHA256SUMS" "$b/SHA256SUMS"
cmp "$a.tar.gz" "$b.tar.gz"
~~~

Retain the source manifest, toolchain details and comparison results with the package. Two matching builds on the same host demonstrate repeatability for that host and dependency set. Run the same comparison on a second independently provisioned host for release evidence.

## Sign the preview offline

Build `ds-preview-verify` from a trusted checkout or provision it separately through a trusted channel. Its build stays outside the archive that it will verify.

~~~sh
cargo build --release --offline --locked -p ds-preview-sbom --bin ds-preview-verify
verifier="${CARGO_TARGET_DIR:-$PWD/target}/release/ds-preview-verify"
archive="$prefix.tar.gz"
release_sequence=1
cat "$archive" | "$verifier" describe "$release_sequence" > "$archive.release.json"
~~~

Choose a positive release sequence that increases with each published preview. The canonical statement fixes the product, channel and target and includes the byte length and SHA-256 digest of the archive. Keep the SBOM and build evidence alongside the signed statement.

Sign the statement bytes, including their final newline, with the approved offline Ed25519 signer. The detached signature is 64 raw bytes. Supply the public key in DER SubjectPublicKeyInfo format. With an authorized OpenSSL-based signer, export the public key and sign the statement.

~~~sh
openssl pkey -in "$approved_signing_key" -pubout -outform DER -out release-key.der
openssl pkeyutl -sign -inkey "$approved_signing_key" -rawin \
  -in "$archive.release.json" -out "$archive.release.sig"
~~~

Publish the archive, statement, signature and public key only after release approval. Provision the SHA-256 digest of the DER public key through an independent trusted channel. Test keys are valid only in the synthetic validation procedure. [Validation results](validation.md#verify-a-signed-preview-before-extraction)

## Authenticate and extract the archive

Use the approved public-key digest and minimum release sequence from local release policy. The input pipe carries the statement line, DER key, raw signature and archive bytes in that order. The verifier applies the same offline pipe guard as the metadata readers, accepts up to 64 MiB of compressed archive bytes and emits the archive only after the signature, sequence and digest checks pass. The emitted bytes come from the buffer that was verified.

~~~sh
set -o pipefail
umask 077
destination="$(mktemp -d "$PWD/verified-preview.XXXXXX")"
cat "$archive.release.json" release-key.der "$archive.release.sig" "$archive" |
  "$verifier" verify "$approved_key_sha256" "$minimum_release_sequence" |
  tar --extract --gzip --file=- --directory "$destination" --no-same-owner --no-same-permissions
(
  cd "$destination"
  sha256sum --strict --check SHA256SUMS
)
~~~

Advance the trusted minimum after approving an update. For a signing-key revocation, replace the trusted digest through the independent release channel before accepting another package. To restore an older approved build while preserving the sequence floor, issue a newly signed archive statement with a higher sequence and record the reason. The operator manages the trust settings and publishes the revocation.

Independent source and build provenance, cross-host reproducibility, production key custody and redistribution approval remain release gates.
