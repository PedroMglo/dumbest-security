# Temporary directory watch

Run `target/debug/dumbest-security watch 2 fixtures` in the trusted checkout. The default invocation reports aggregate metadata for one explicit local directory on Linux, for 1 to 60 seconds. Output is a sequence of JSON lines with coverage, pass number, directory count, change and overflow flags, then a final reason.

The process installs the scan guard, pins the root and repeatedly checks its device and inode. Directory subscriptions use verified handles and are installed before reading children. The walker retains the normal entry, depth, scope and path limits. No event name becomes a lookup target or a log field. The initial traversal builds the watch set. Idle sessions perform no further tree walks.

After a complete pass, file changes are coalesced over 100 ms. The reader maps kernel watch descriptors to directories recorded during traversal. It reopens each affected directory from the pinned root with mount and identity checks, recounts its direct files and retains counts for unaffected directories. Directory changes, unknown watches, queue overflow or saturation, incomplete scans and failed selective refreshes require a full bounded pass with new subscriptions. A pass records whether another change was pending. `selective` indicates whether earlier counts were reused. `entries_checked` is the number of walker visits in the successful update, excluding any discarded attempt. Coverage describes the whole reconciled scope.

Before reusing counts, the watcher also reopens the directories with no reported changes and checks their recorded identities. A directory can acquire a covering mount while its watch descriptor remains attached to the original object. A refused lookup makes the watcher rebuild with a full pass. The identity checks are separate from the walker visit count.

During idle polling and before reusing counts, the watcher compares the mount table for the selected scope. Mount changes trigger a fresh walk even when inotify emits no file event. A change detected while reconciling a pass discards its candidates and version anchors before publication. An unrelated mount leaves the watched scope eligible for selective reconciliation.

At most 256 directories are watched and at most 16 updates are attempted. Exit 0 means the window elapsed without recorded gaps. Partial coverage, cancellation, a pass limit or outstanding changes at the deadline return 2. Invalid or replaced scopes, subscription failure and unsupported enforcement return 1. Treat missing terminal output as an interrupted session. Deadlines are cooperative during filesystem calls.

With `watch SECONDS DIRECTORY --save ABS_DIR KEY_DIR DOMAIN RUN_PREFIX`, a stable pass records a normal encrypted SQLite scan under `RUN_PREFIX-1`, `RUN_PREFIX-2` and so on. Unchanged directories contribute their previous validated inventory. The default registry records [metadata-only occurrences for unprofiled files](file-profiles.md#inventory-unprofiled-files). If notifications arrive before emission, `saved_run` is `null` and the worker reconciles again within the bounded window. A fresh watch starts with a full pass and needs a fresh prefix. Watch output excludes filenames. Compare saved runs with `reconcile`.

The watch exits if the root's current mount or directory identity changes. The [private-namespace test](rust-migration.md#boundaries-still-requiring-review) detaches a bound root after the first update and verifies that the watcher refuses the next lookup. External hard-link writes, changes below the watched root, directory races and changes after the last poll can be missed. Never infer absence or deletion. Each saved pass is an evidence snapshot. Persistent kernel checkpoints and coverage of other platforms remain pending.

The standalone Rust test compares selective updates to independent scans, including changes in multiple directories, cross-directory renames, a symlink, cancellation, root substitution and subscription limits. Unit tests decode synthetic overflow and truncated records. Actual kernel queue exhaustion has not been forced.

## Record and observe file versions

```sh
dumbest-security watch 15 ./synthetic-root \
  --save DB KEYS domain.synthetic WATCH_PREFIX --observe-formats --with-headers
```

Add `--record-move-evidence` to a saved watch to record version anchors for a later [pending observation](catalog.md#observe-pending-formats-from-the-original-scan-roots). A version-tracking watch performs a fresh bounded metadata walk for each update and [rechecks the recorded versions](file-profiles.md#stable-directory-checks-and-candidate-budgets) before emitting the pass. Idle time keeps the same event-driven behavior.

`--observe-formats` enables version tracking and runs confined format workers after each stable pass is saved. It requires a synthetic SQLite catalog at format 27 or later. Fresh watches use profile registry 5 in this mode unless a registry is specified. Add [`--with-headers`](catalog.md#observe-headers-in-larger-files) on format 28 to include a prefix of larger files.

Each saved pass adds an `observation` receipt for eligible tracked occurrences, with its batch status and committed observations. Use the [capture review](catalog.md#review-format-evidence-across-a-capture) to inspect files outside the read limit or lacking version evidence. The format report IDs use the saved scan ID as their prefix. Further filesystem changes can invalidate the saved version before its content is read. The watch waits for the current observation before starting another pass. Once the watch window closes, an active batch can finish and remaining occurrences stay pending. The final row carries `observation_partial`. Exit status 2 also covers an incomplete or refused observation.

To resume a saved pass, use `observe-pending-formats --all` with that scan ID and the same directory scope. The catalog skips reports already committed. Choose a fresh report prefix if an existing report ID caused a conflict. Compare the archived evidence with [`reconcile-formats`](catalog.md#reconcile-verified-formats-across-two-captures).
