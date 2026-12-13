# Temporary directory watch

Run `target/debug/dumbest-security watch 2 fixtures` in the trusted checkout. This Linux command accepts one explicit local directory for 1 to 60 seconds. It starts no service and writes no database. Output is a sequence of JSON lines with aggregate coverage, pass number, directory count, change and overflow flags, then a final reason.

The process installs the scan guard, pins the root and repeatedly checks its device and inode. Directory subscriptions use verified handles and are installed before reading children. The walker retains the normal entry, depth, scope and path limits. No event name becomes a lookup target or a log field. The initial traversal builds the watch set. Idle sessions perform no further tree walks.

After a complete pass, file changes are coalesced over 100 ms. The reader maps kernel watch descriptors to directories recorded during traversal. It reopens each affected directory from the pinned root with mount and identity checks, recounts its direct files and retains counts for unaffected directories. Directory changes, unknown watches, queue overflow or saturation, incomplete scans and failed selective refreshes require a full bounded pass with new subscriptions. A pass records whether another change was pending. `selective` indicates whether earlier counts were reused. `entries_checked` is the number of walker visits in the successful update, excluding any discarded attempt. Coverage describes the whole reconciled scope.

At most 256 directories are watched and at most 16 updates are attempted. Exit 0 means the window elapsed without recorded gaps. Partial coverage, cancellation, a pass limit or outstanding changes at the deadline return 2. Invalid or replaced scopes, subscription failure and unsupported enforcement return 1. Treat missing terminal output as an interrupted session. Deadlines are cooperative during filesystem calls.

External hard-link writes, detached mounts, directory races and changes after the last poll can be missed. Never infer absence or deletion. Resume with a new explicit scan. Durable checkpoints, mount-change tests and coverage of other platforms remain pending.

The standalone Rust test compares selective updates to independent scans, including changes in multiple directories, cross-directory renames, a symlink, cancellation, root substitution and subscription limits. Unit tests decode synthetic overflow and truncated records. Actual kernel queue exhaustion has not been forced.
