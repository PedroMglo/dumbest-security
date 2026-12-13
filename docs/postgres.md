# Experimental local PostgreSQL coverage

The default catalog remains embedded SQLCipher. Only the separate Rust executable `ds-pg-store` can use the PostgreSQL driver. There is no automatic export. This experiment stores aggregate **metadata coverage** for a numeric run ID. It cannot store a graph, locations, identifiers from the graph, file profiles, raw paths, credentials or correlation tags. Treat even counts as sensitive. Use one disposable database per synthetic domain. Do not expose a server or use an existing database.

## Reproduce the integration test

Pre-provision the PostgreSQL 17 tools and locked Rust dependencies. Run as an ordinary account in a private local checkout with a short absolute path.

```sh
DS_PG_BIN=/usr/lib/postgresql/17/bin cargo test --offline --locked -p ds-pg-store -p ds-storage --features postgres-synthetic --test broker --test postgres_synthetic
```

The Rust harness creates fresh temporary clusters with empty listen_addresses, a private Unix socket, peer authentication, no host access and an empty inherited environment. The broker case provisions the dedicated role and applies migration 0003. The other test exercises independent schema drafts 0001 and 0002. The harness stops each cluster before cleanup.

## Contract and trust boundary

- `ds-pg-store put SOCKET_DIR PORT DATABASE RUN_NUMBER` consumes a single coverage JSON object on an anonymous stdin pipe, such as the output of the CLI coverage command. `get` with the same arguments returns the typed aggregate. There is no host argument. The port selects a Unix socket filename. IDs are decimal 1 through 4294967295. Retrying an identical record succeeds. Conflicting writes fail.
- Run only with trusted same-UID processes and a trusted PostgreSQL installation. Startup checks unprivileged single-threaded execution, descriptor hygiene and local mounts. Seccomp restricts socket creation to Unix during setup. The owner-only socket is pinned beneath an owner-only directory and peer UID checked. A second default-deny policy prohibits new connections, opens, descriptor passing and process creation before reading the pipe or starting the PostgreSQL protocol. The process has an address space cap and a 15-second alarm.
- The worker reserializes the bounded, closed-field aggregate, checks the fixed role, privileges and Unix-only server configuration and uses parameterized statements. No DSN, DNS, authentication secret, remote configuration, dynamic SQL, automatic retry or fallback is supported. Input rejection emits a fixed diagnostic. See the [synthetic test](../crates/pg-store/tests/broker.rs).
- The caller must authorize the selected aggregate and output channel. Counts can themselves encode information. Same-UID compromise, a malicious server, unrelated grants, inherited output forwarding, crash recovery and database administration are outside these tests. The peer check alone cannot establish server provenance or verify pg_hba.conf. The SQL privilege check covers role attributes, membership and the target table and schema. Verify the entire deployment independently before expanding use.
- Private TCP, including LAN and Tailscale, remains disabled pending destination and route confinement, TLS and authorization tests. Public endpoints are unsupported.
