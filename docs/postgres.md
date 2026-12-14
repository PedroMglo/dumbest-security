# Experimental local PostgreSQL coverage

The default catalog remains embedded SQLCipher. Only the separate Rust executable `ds-pg-store` can use the PostgreSQL driver. There is no automatic export. The default operation stores aggregate **metadata coverage** for a numeric run ID. The optional scan operation adds two numeric timestamps and a sequence of allowlisted file profiles. Both exclude raw paths, file sizes, source names, arbitrary IDs and edges, credentials and correlation tags. Treat even counts as sensitive. Use one disposable database per synthetic domain. Do not expose a server or use an existing database.

## Reproduce the integration test

Pre-provision the PostgreSQL 17 tools and locked Rust dependencies. Run as an ordinary account in a private local checkout with a short absolute path.

```sh
DS_PG_BIN=/usr/lib/postgresql/17/bin cargo test --offline --locked -p ds-pg-store -p ds-storage --features postgres-synthetic --test broker --test postgres_synthetic
```

The Rust harness creates fresh temporary clusters with empty listen_addresses, a private Unix socket, peer authentication, no host access and an empty inherited environment. The broker case provisions the dedicated role and applies migrations 0003 and 0004. The other test exercises independent schema drafts 0001 and 0002. The harness stops each cluster before cleanup.

## Optional synthetic scan projection

After migration 0004, use `put-scan` or `get-scan` with the same arguments as `put` or `get`. The two records commit together. A conflicting run or profile sequence is refused. Reads verify the stored summary agrees with the projection. These operations are restricted to the synthetic domain and a dedicated test database. Do not mix domains or reuse a run ID for unrelated scans.

The scanner can emit the projection directly with `scan --snapshot TARGET...` instead of writing SQLite. `snapshot DB KEYS domain.synthetic RUN` explicitly projects an existing encrypted synthetic catalog. Both can feed the broker on an anonymous pipe. `from-snapshot catalog`, `from-snapshot lineage occ.00000` and other read-only queries accept the same record on an anonymous pipe. No path argument, URL or unbounded graph JSON is accepted as input to this reader. The SQLite and PostgreSQL readers share a Rust port.

Test the format locally without a database server using a synthetic file.

```sh
set -o pipefail
target/debug/dumbest-security scan --snapshot fixtures/graph-v1.json | target/debug/dumbest-security from-snapshot catalog
```

Check both exit statuses when piping. A partial scan may still have been stored. Snapshot v1 permits at most 512 KiB, 19,999 profiles and a bounded graph. Timestamps are UTC nanoseconds since the Unix epoch. Membership in this format authorizes no trust in the producer. Anonymous pipes provide transport only. The profile order, times and counts remain sensitive. A deterministic filename-only graph is reconstructed for queries. Richer evidence, per-location history and review events remain local.

## Contract and trust boundary

- `ds-pg-store put SOCKET_DIR PORT DATABASE RUN_NUMBER` consumes a single coverage JSON object on an anonymous stdin pipe, such as the output of the CLI coverage command. `get` with the same arguments returns the typed aggregate. There is no host argument. The port selects a Unix socket filename. IDs are decimal 1 through 4294967295. Retrying an identical record succeeds. Conflicting writes fail.
- Run only with trusted same-UID processes and a trusted PostgreSQL installation. Startup checks unprivileged single-threaded execution, descriptor hygiene and local mounts. Seccomp restricts socket creation to Unix during setup. The owner-only socket is pinned beneath an owner-only directory and peer UID checked. A second default-deny policy prohibits new connections, opens, descriptor passing and process creation before reading the pipe or starting the PostgreSQL protocol. The process has an address space cap and a 15-second alarm.
- The worker reserializes the bounded, closed-field input, checks the fixed role, privileges and Unix-only server configuration and uses parameterized statements. No DSN, DNS, authentication secret, remote configuration, dynamic SQL, automatic retry or fallback is supported. Input rejection emits a fixed diagnostic. See the [synthetic test](../crates/pg-store/tests/broker.rs).
- The caller must authorize the selected projection and output channel. Counts can themselves encode information. Same-UID compromise, a malicious server, unrelated grants, inherited output forwarding, crash recovery and database administration are outside these tests. The peer check alone cannot establish server provenance or verify pg_hba.conf. The SQL privilege check covers role attributes, membership and the target table and schema. Verify the entire deployment independently before expanding use.
- Private TCP, including LAN and Tailscale, remains disabled pending destination and route confinement, TLS and authorization tests. Public endpoints are unsupported.

## Reading a projection

The broker applies an empty Landlock filesystem ruleset after selecting its Unix peer. The standalone `from-snapshot` command requires an anonymous stdin pipe. Before reading any projection bytes it installs resource limits, an empty Landlock filesystem ruleset and a second Seccomp filter. Reads are limited to stdin, writes to stdout and stderr. The allocator can request private non-executable anonymous mappings. The filter denies file opens, new descriptors, file-backed mappings, network and process creation. A stalled producer can cause the reader to time out. Treat missing output or a failed process as an incomplete query. The policy cannot prevent a trusted launcher from forwarding output.

## Privilege checks and shared contract

For PostgreSQL 17 the worker checks the requested database, session role and search path. It refuses database CREATE or TEMPORARY, schema creation or delegated usage, write privileges beyond INSERT, column-level UPDATE or REFERENCES, delegated read or insert rights and MAINTAIN on the selected tables. The disposable test cluster removes PUBLIC's default temporary-table privilege on its dedicated database. The application never changes grants. A normal installation with default privileges may refuse the connection.

The worker expects two-column, persistent ordinary tables with the documented names and types. Views, partitions, inheritance, row-level security, rules and user triggers are outside this contract. The checks are a point-in-time preflight. They cannot establish server provenance, detect every unrelated grant or prevent concurrent administration. Use a trusted dedicated database.

The [shared Rust cases](../crates/storage/tests/common/projection.rs) run twice per record through the SQLCipher reader and the PostgreSQL executable. They compare coverage, allowed projections, full reconstructed graphs and missing-coverage flags on empty, partial and multi-page synthetic sets. The SQLite test reopens the encrypted database. The broker test checks row counts and refusal of extra grants and schema changes. The shared contract covers filename metadata only.
