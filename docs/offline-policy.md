# ADR-006 — Mandatory offline-only operation

Status: accepted owner requirement, 2026-12-13. Supersedes any earlier language permitting network communication, hosted CI, APIs or automatic distribution.

ADR-007 (rust-storage-architecture.md) supersedes the blanket database prohibition only for the isolated, explicitly configured PostgreSQL storage adapter. Discovery remains strictly offline. Same-host Unix socket or explicitly configured trusted private LAN/VPN/overlay (including Tailscale) is authorized for storage only. Private TCP implementation remains gated on validated confinement. Public/external database connectivity and network administration are out of scope.

## Invariants

1. **No runtime network communication.** No internet, LAN, localhost TCP/UDP or Unix sockets in the scanner. No external services, analytics, DNS, telemetry, crash reporting, online validation, automatic downloads, cloud model calls or background updates. No online-mode switch.
2. **Local data plane.** Discovery, matching, cryptography, catalog, graph, reports, alerts, tests and UI remain on the host. A native UI/CLI and embedded SQLite are the default. No REST listener, remote MCP or server sync. PostgreSQL storage exception is governed by ADR-007.
3. **Local sources only.** Explicitly selected local disks and authorized files. Remote filesystems, auto-mounts, FUSE and unknown types fail closed. Local snapshots of vault/provider records may be imported; the program never contacts the provider. No cloud-synced storage for reports, catalog, caches or keys.
4. **No secret material leaves the trusted source adapter.** No raw values in persisted output, including logs, test artifacts, exception diagnostics or prompts. Paths, graph, fingerprints and metadata are sensitive too. No automatic exports. A future multi-host feature may only be explicitly user-approved, encrypted, integrity-checked offline bundles transferred manually; it must never transport raw secrets and may be disabled entirely. No network sync.
5. **Offline builds and validation.** Use verified, locally pre-provisioned toolchains and dependencies, with hashes and licenses reviewed. No package downloads at runtime or test time. Hosted Actions workflow removed. GitHub stores source and synthetic fixtures only; publishing code is an explicitly authorized development operation, not a feature of the application.

## Linux reference implementation

Use the native binary from a trusted local checkout on Linux x86_64 with a compatible libseccomp.so.2. The dynamic loader refuses startup without this library. The kernel filter is installed before scanning or plan generation and inherited across exec. It denies IPv4, IPv6, Unix sockets, socket operations, io_uring and selected alternate FD/namespace paths. An inherited socket, nonlocal file descriptor or threaded startup causes refusal. Unsupported platforms or filter failures cause scan refusal.

The scanner reads Linux mount metadata and rejects known network/unknown filesystems before accessing requested paths and nested entries. This is a conservative mount-type allowlist, not proof of physical locality. The mount policy and descriptor guard are defense in depth; no actual secret values are read by this metadata-only scanner.

`scan` and `watch` require Landlock ABI 3 or newer. The ruleset allows directory enumeration below pinned scan roots. It denies opening regular files in the scan scope for reading or writing. `scan --save` grants the necessary file access to the separately checked private catalog and key directories. Landlock does not mediate all metadata operations. The walker still enforces the mount policy and checks opened handles. The sealed computation and projection workers apply a ruleset with no filesystem exceptions before their final Seccomp filter.

## Limits and production gates

Trusted OS/kernel, library loader, local checkout, dependencies, caller and storage configuration are prerequisites. Do not run from remote/synchronized storage or pipe stdout into another process that transmits it. A local block filesystem may be remotely backed, an overlay may contain nonlocal layers, sync agents may copy apparently local files, and another privileged process may change mounts. The program cannot prevent these host-level actions. It cannot retroactively protect data already accessed by a compromised host or external application. No absolute zero-leak claim.

Before content-reading connectors or persistent catalog are production-enabled, require a dedicated isolated worker, audited filesystem confinement (including mount races), no inherited data channels, restrictive local storage/permissions, explicit export controls, synthetic canary tests, adversarial egress tests and independent review. Other OSes require equivalent kernel-level isolation or remain unsupported. No external plugin, UI, or dependency may weaken these requirements.

## Local verification

Follow the [Rust migration and regression checks](rust-migration.md). Contract validation runs with the workspace tests using a pre-provisioned dev dependency. All fixtures must be synthetic.
