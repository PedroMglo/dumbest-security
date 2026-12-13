# ADR-006 — Mandatory offline-only operation

Status: accepted owner requirement, 2026-12-13. Supersedes any earlier language permitting network communication, hosted CI, APIs or automatic distribution.

ADR-007 (rust-storage-architecture.md) supersedes the blanket database prohibition only for the isolated, explicitly configured PostgreSQL storage adapter. Discovery remains strictly offline. Same-host Unix socket or explicitly configured trusted private LAN/VPN/overlay (including Tailscale) is authorized for storage only. Private TCP implementation remains gated on validated confinement. Public/external database connectivity and network administration are out of scope.

## Invariants

1. **No runtime network communication.** No internet, LAN, localhost TCP/UDP or Unix sockets in the scanner. No external services, analytics, DNS, telemetry, crash reporting, online validation, automatic downloads, cloud model calls or background updates. No online-mode switch.
2. **Local data plane.** Discovery, matching, cryptography, catalog, graph, reports, alerts, tests and UI remain on the host. A native UI/CLI and embedded SQLite are the default. No REST listener, remote MCP or server sync. PostgreSQL storage exception is governed by ADR-007.
3. **Local sources only.** Explicitly selected local disks and authorized files. Remote filesystems, auto-mounts, FUSE and unknown types fail closed. Local snapshots of vault/provider records may be imported; the program never contacts the provider. No cloud-synced storage for reports, catalog, caches or keys.
4. **No secret material leaves the trusted source adapter.** No raw values in persisted output, including logs, test artifacts, exception diagnostics or prompts. Paths, graph, fingerprints and metadata are sensitive too. No automatic exports. A future multi-host feature may only be explicitly user-approved, encrypted, integrity-checked offline bundles transferred manually; it must never transport raw secrets and may be disabled entirely. No network sync.
5. **Offline builds and validation.** Use verified, locally pre-provisioned toolchains and dependencies, with hashes and licenses reviewed. No package downloads at runtime or test time. Hosted Actions workflow removed. GitHub stores source and synthetic fixtures only; publishing code is an explicitly authorized development operation, not a feature of the application.

## Legacy reference implementation (migration evidence only)

Start from a trusted local checkout with `python3 -E -S -B -m dumbest_security scan ...`. -E ignores Python environment options, -S disables site startup, -B avoids bytecode writes. Linux and a locally installed compatible libseccomp.so.2 are required; no silent fallback. The kernel filter is installed before scanning or plan generation and inherited across exec. It denies IPv4, IPv6, Unix sockets, socket operations, io_uring and selected alternate FD/namespace paths. An inherited socket, nonlocal file descriptor or threaded startup causes refusal. Unsupported platforms or filter failures cause scan refusal.

The scanner reads Linux mount metadata and rejects known network/unknown filesystems before accessing requested paths and nested entries. This is a conservative mount-type allowlist, not proof of physical locality. The mount policy and descriptor guard are defense in depth; no actual secret values are read by this metadata-only scanner.

## Limits and production gates

Trusted OS/kernel, interpreter, library loader, local checkout, dependencies, caller and storage configuration are prerequisites. Do not run from remote/synchronized storage or pipe stdout into another process that transmits it. A local block filesystem may be remotely backed, an overlay may contain nonlocal layers, sync agents may copy apparently local files, and another privileged process may change mounts. The program cannot prevent these host-level actions. It cannot retroactively protect data already accessed by a compromised host or external application. No absolute zero-leak claim.

Before content-reading connectors or persistent catalog are production-enabled, require a dedicated isolated worker, audited filesystem confinement (including mount races), no inherited data channels, restrictive local storage/permissions, explicit export controls, synthetic canary tests, adversarial egress tests and independent review. Other OSes require equivalent kernel-level isolation or remain unsupported. No external plugin, UI, or dependency may weaken these requirements.

## Legacy local verification (Rust parity pending)

From a trusted checkout on Linux with pre-provisioned Python and libseccomp:

    python3 -E -S -B -m unittest discover -s tests -p test_offline.py -v
    python3 -E -S -B -m unittest discover -s tests -p test_scanner.py -v

Schema validation additionally needs a trusted, pre-provisioned local jsonschema installation. The existing contract tests report skipped if it is not available; a complete release gate must require them. Do not install dependencies online for these commands. All fixtures are synthetic. Do not run tests against real credential files.
