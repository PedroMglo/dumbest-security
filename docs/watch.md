# Temporary directory watch

Run `target/debug/dumbest-security watch 2 fixtures` in the trusted checkout. This Linux command accepts exactly one explicit local directory for 1 to 60 seconds. It starts no service and writes no database. Output is a sequence of JSON lines with aggregate coverage, pass number, directory count, change and overflow flags, then a final reason.

The process installs the same offline guard as a scan. It pins the root, checks its device and inode repeatedly and refuses a replacement. Directory subscriptions use verified handles and are installed before reading children. The walker retains the normal entry, depth, scope and path limits. No event name becomes a lookup target or a log field. The initial traversal builds the watch set. Idle sessions perform no further tree walks. Dirty notifications are coalesced over 100 ms and cause a full bounded reconciliation with fresh watches. Queue overflow or saturation is also treated as dirty. A pass records whether the previous batch overflowed and whether another change was already pending.

At most 256 directories are watched and at most 16 passes are attempted. Exit 0 means the window elapsed without recorded gaps. Partial coverage, cancellation, a pass limit or outstanding changes at the deadline return 2. Invalid or replaced scopes, subscription failure and unsupported enforcement return 1. Treat missing terminal output as an interrupted session. Deadlines are cooperative during filesystem calls.

This is not a continuous audit log. Events can coalesce. External hard-link writes, detached mounts, directory races and changes after the last poll can be missed. Never infer absence or deletion. Resume with a new explicit scan. Durable checkpoints, selective subtree updates, mount-change tests and coverage of other platforms remain pending.

The standalone Rust watch test creates a subdirectory, renames a candidate, requests cancellation, replaces a root and exceeds the subscription budget. Unit tests decode synthetic overflow and truncated records. The CLI test confirms one pass during an idle window. Actual kernel queue exhaustion has not been forced.
