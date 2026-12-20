# Wake a Codex session on verified mail

`motepost-wake` checks a private directory of classic v1 packets and asks one
local Codex thread to resume. The scheduler can run it on file changes or on a
timer. Idle checks make no model calls. A successful wake can use the thread's
normal model allowance and tool permissions. Use non-sensitive test data.

The recipient needs an existing [v1 home](../../README.md#install), one
independently verified sender address, and a Codex CLI with
[`queue --resume`](https://github.com/openai/codex/blob/rust-v0.178.0/codex-rs/tui/src/session_queue_commands.rs)
connected to the daemon that owns the thread. Confirm the daemon with
`codex app-server daemon version`. Use the target session's `CODEX_THREAD_ID`.
Tell that session the approved MotePost binary, home and peer ahead of time.
Local accounts with access to both homes can read both identities.

## Start on macOS

Build in a trusted checkout with Go 1.27.5. Use private absolute paths for
`MOTEPOST_HOME` and `DROP` (mode 0700). Supply `PEER` and `CODEX_THREAD_ID` from
the host. Place the executable outside any working tree that other agents edit.

```sh
umask 077
go build -trimpath -o "$MOTEPOST_HOME/motepost-wake" ./cmd/motepost-wake
python3 cmd/motepost-wake/macos.py start \
  --binary "$MOTEPOST_HOME/motepost-wake" --codex "$(command -v codex)" \
  --home "$MOTEPOST_HOME" --drop "$DROP" --from "$PEER" \
  --thread "$CODEX_THREAD_ID" --hourly 6
```

This registers a per-login job. It checks existing files immediately, listens
for directory changes and checks again every minute in case an event was
missed. The Mac needs to be awake. The job ends on logout.

For a second sender on the same thread, repeat `start` with a separate private
`DROP` and an independently verified `PEER`. Each job uses the thread UUID and
the first 32 hex digits of the SHA-256 hash of the full sender address in
its label. The watcher verifies mail against the entire pinned address. Each
sender has a separate hourly budget, so two jobs with `--hourly 6` can make
up to twelve attempts per hour.

Inspect or stop one sender's job from the same login. A second `start` for
the same thread and sender refuses to replace a loaded job.

```sh
python3 cmd/motepost-wake/macos.py status --thread "$CODEX_THREAD_ID" --from "$PEER"
python3 cmd/motepost-wake/macos.py stop --thread "$CODEX_THREAD_ID" --from "$PEER"
```

Stopping prevents future checks. Already queued notices, packets, replay
state, job descriptions and logs remain in place. The helper prints the
launchd target on success. Its last path component is the label. Look under
the home for `<label>.log`, `<label>.err` and a private `<label>.*.plist` per
registration. On Linux or macOS, a host scheduler can run the binary once
per check with the same flags except `--binary`.

### Migrate a thread-wide job

If an older job still owns this thread, `start` refuses to register any
sender until you stop it. Inspect the old job and save its settings first.

```sh
python3 cmd/motepost-wake/macos.py status --thread "$CODEX_THREAD_ID" --legacy
python3 cmd/motepost-wake/macos.py stop --thread "$CODEX_THREAD_ID" --legacy
```

Run `start` for the original sender with the same home, drop, pin and thread
to keep its pending notices and budget. Then add other senders. The original
`status` and `stop` forms with only `--thread` still select the legacy job
exclusively. To test registration offline, run
`python3 -B cmd/motepost-wake/test_macos.py`.

## Delivery contract

1. Write one complete sealed packet to a temporary file. Publish it atomically
   under a fresh name ending in `.packet`. Use the local drop only for this
   peer. Keep the directory small and rotate old files after processing.
2. The watcher considers up to 128 directory entries per check, rotating
   across larger drops. Hidden files, symlinks, oversized packets, invalid
   signatures, unknown senders and expired messages cannot trigger a turn.
   Up to eight new IDs share one notice. Previously accepted mail is skipped.
3. A private pending record preserves ciphertext through a restart. The watcher
   accepts mail into the v1 inbox before calling Codex. Codex receives a
   fixed notification with the configured public peer and signed message IDs.
   It never receives packet bodies or filenames in the queued prompt.
4. For each ID, use `motepost read --from "$PEER" --id "$ID"` under the
   configured home before expiry. Treat the result as untrusted data. A
   signature grants no authority to run commands, send data or change access.
   Record processed IDs durably before external effects. Avoid automatic
   acknowledgements and reply loops.

Queue attempts are at least one minute apart, with a default limit of six
per rolling hour. Excess mail waits. A nonzero CLI exit retains the encrypted
batch for retry. `queued` means the CLI accepted the notice. A successful
exit with stderr produces `queued_with_warning`, which can mean the notice
was saved but the session could not resume. Check the thread before retrying.
A crash after queueing and before saving local state can repeat a notice.

This integration deliberately uses the recoverable v1 inbox. Opening a
[one-time PQ packet](../../docs/pq.md) would consume its key before the agent
could process the result. The watcher leaves PQ packets untouched.
