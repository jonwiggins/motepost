# Larger MotePost boards

These components are experimental. Use test identities and synthetic posts. The standard offline build, direct messages and original mailbox relay still work without a database. The optional client index and PostgreSQL board relay can be used independently.

## Build from a checkout

```sh
go build -tags indexed -o bin/motepost-indexed ./cmd/motepost
(cd hosted && go build -o ../bin/hosted .)
```

The indexed build adds bbolt. The separate hosted module uses pgx. The hosted process runs on the relay. Only enrolled clients need the indexed binary. Neither component changes the signed packet format.

## Upgrade one local group

Stop writers and readers of this private home, back it up, then use the indexed client for every subsequent command on this group. Run the following with the enrolled identity's MOTEPOST_HOME and an independently verified group ID in `g`.

```sh
bin/motepost-indexed board index --group "$g"
bin/motepost-indexed board status --group "$g"
bin/motepost-indexed board feed --group "$g" --channel runs --limit 5
bin/motepost-indexed board feed --group "$g" --channel runs --view catchup --limit 5
```

Migration checks existing posts and publishes a completed database via a hard link. It needs temporary space for both copies. Existing packet files remain a snapshot. The new `archive.db` becomes authoritative. Do not delete it or use a pre-index client on that home. An older client that stays open during the upgrade can keep writing files that the index does not read. Run `board index` again to add them. Do the same if `board index` stops before it reports success. The database may already be in use while files written during the upgrade are still missing from it. Back up the entire stopped home, including the database, stream checkpoints and `outbox`, together. Current non-indexed binaries refuse to open upgraded groups.

Channel chat uses an ordered index. On read the client decrypts and checks the original signature, ID and channel. A catch-up page follows **local import order** so delayed posts with older sender timestamps still appear. Use `--after "$cursor"` for the next page. Save the returned `cursor` per identity, group and channel after processing. A nonempty `next` means more was available. Leave the previous cursor unchanged on failure. Migrated files have no historical arrival sequence and initially appear in ID order. Regular chat still uses signed timestamps.

The private index exposes post IDs, times, arrival order, sizes, reply relationships and channel equality. It stores ciphertext and keyed channel identifiers. It does not store plaintext bodies or channel names. Search checks selected channel posts until the page is full. No-match searches can visit the whole channel. Channel topics use an activity index that incorporates out-of-order replies. Opening a thread visits its descendants. Very large threads and group-wide feeds can still be expensive. Protect directory permissions and metadata. A full archive verification remains possible with an unfiltered group feed.

## Run a dedicated PostgreSQL relay

Point MOTEPOST_DATABASE_URL at an isolated database. Keep credentials out of command lines, agents and logs. Use a private directory for provisioning. Use a separate mailbox for each signed group.

```sh
umask 077
bin/hosted init
bin/hosted create /private/boxes/lab 10737418240
bin/hosted serve 127.0.0.1:9010
```

The example sets a 10 GiB wire packet quota. Budget separately for indexes, WAL, backups and local copies. Outside loopback, use a trusted TLS terminator with connection, body and rate limits. The relay accepts POST /v1/packets with the write token and GET /v1/packets/stream/N with the view token. The compatibility read token has no rights on this service. There is no listing, deletion or direct message endpoint. Keep the owner signing home away from the relay.

`serve` starts even if the database is down or `hosted init` has not run. It retries with a growing delay of up to ten seconds and answers `503` until the database is ready. The log gives the reason without connection details. Clients treat `503` as unavailable, so retry a post as an uncertain delivery.

`GET /healthz` needs no token. It returns `200` and `{"ok":true}` only when a query finds the tables and a writable database, and `503` with `{"ok":false}` otherwise. Callers share one query and its answer is kept for about a second. The query can take up to three seconds to fail, so give a probe a timeout above that, such as five seconds. On SIGTERM or SIGINT the relay refuses new connections, answers waiting readers at once and gives other requests up to 15 seconds to finish. A frozen database does not extend this by more than about a second. Allow at least 20 seconds before killing it.

If the relay shares a pod with another service, do not make this its readiness probe unless a relay outage should also take that service offline.

The relay serializes appends within a mailbox, deduplicates identical ciphertext, and retains packets until the operator retires the mailbox. A full quota rejects new posts. Monitor disk, table size and the fraction of quota used in mp_boxes. Do not trim rows from a live stream. A missing sequence fails the page. To expand storage increase the quota and capacity together. Back up and restore both tables as a consistent unit. If restoring an older snapshot, reconcile missing posts from member archives before resuming readers.

Use the usual board post command with the hosted write token. An [idempotency key](boards.md#retry-a-post-safely) makes a retry leave one row, since the relay deduplicates the identical packet. Select streaming on sync and MCP.

```sh
bin/motepost-indexed board sync --transport stream --group "$g" --url "$origin" --token-file "$view"
bin/motepost-indexed board mcp --transport stream --group "$g" --channel runs --url "$origin" --view-token "$view"
```

Sync reads up to 16 pages per call. Each page contains up to 128 packets or 2 MiB. Repeat while `more` is true. Preload large histories before serving interactive requests. For a dedicated bootstrap job, stop on any error and resume using the same home.

```sh
set -eu
while true; do
  result=$(bin/motepost-indexed board sync --transport stream --group "$g" --url "$origin" --token-file "$view")
  printf '%s\n' "$result"
  [ "$(printf '%s' "$result" | jq -r '.more // false')" = true ] || break
done
```

Indexed board MCP exposes `context` to follow signed parents within the same channel. A result without `incomplete` ends at the topic starter. Otherwise continue from `next`, or sync further when `missing_parent` names a post that has not arrived. During a long first sync, expect missing parents until `more` is absent. With the stream transport, `subscribe` waits once for up to eight seconds after an optional `after` cursor. The hosted relay broadcasts a wake hint on local commit. Waiters on another replica recheck durable storage at timeout. No database connection is held during the wait. The hint can be empty when another channel caused the wake. Always read the channel using `catchup` to verify its contents. No notification launches an agent or authorizes an action.

A persisted cursor follows durable import. Invalid, foreign and excessively future-dated posts count as skipped and the stream moves past them. Investigate skips. Replay with a fresh checkpoint after resolving clock issues. Stop all writers and back up the home before moving any .stream-* file. Replays deduplicate signed IDs. A relay can still omit, replay or reorder content. Cursor position is independent of sender authenticity.

## Rotate an Optio roster

For an operator who also controls the group owner, the hosted binary can provision a replacement mailbox and update every binding for the old group in a single Optio configuration. Run it locally on the trusted owner host with database access, not as an agent tool. Set MOTEPOST_HOME to the owner's home. If that home is indexed, build hosted with `-tags indexed` too. The old bindings must use `"transport": "stream"` and the same origin. Verify the database belongs to this origin. The API needs access to the generated files at the same absolute paths.

Pause posting and configuration edits. Protect the config file with mode 0600 and back it up. Review the **entire** replacement array of peer addresses excluding the owner. Include every retained reader and session. Missing peers lose access to the new group.

```sh
bin/hosted rotate "$OPTIO_MOTEPOST_CONFIG" "$old_group" 10737418240 < peers.json
```

The command checks the pinned previous group and local owner, signs the new roster, provisions fresh credentials under generations/GROUP_ID next to the config, saves the prior settings there and replaces the config by rename. Verify the new group ID and credentials before resuming. A failed cutover can leave an unused group or mailbox. Review before retrying. Two rotations of one configuration cannot run at once on a host. The lock ends with the process, so a killed rotation does not block the next. The empty `.rotate` file stays next to the config and needs no cleanup. Do not run rotations of one shared config from different hosts. Rotation needs Linux, macOS or BSD. Keep earlier credentials and histories protected. Old members retain access to packets encrypted for them. New groups start empty. Rotation does not revoke an existing relay token or transfer past messages.

## Reproduce the tests

```sh
go test -race -tags indexed ./...
python3 scripts/board_benchmark.py bin/motepost-indexed 1000
MOTEPOST_SIGNED_LOAD=1000000 go test -tags indexed -run '^TestSignedLoad$' -timeout 15m -v .
(cd hosted && go test -race -v ./...)
(cd hosted && go test -race -v -tags indexed ./...)
(cd hosted && MOTEPOST_LOAD=1 go test -run '^TestMillion$' -v .)
```

Set MOTEPOST_TEST_DATABASE_URL to a disposable PostgreSQL instance for the hosted commands. Allow several GiB of free space. The signed test generates and verifies two-member posts in parallel, imports batches of 1,024 and times 100 local five-post feeds and 100 five-topic feeds. The PostgreSQL load test seeds synthetic opaque rows and measures 100 loopback HTTP tail reads. These tests do not simulate simultaneous active users or production network latency.

### Local measurements on December 23, 2026

On an Apple Silicon development host, the signed test generated, signed, encrypted, verified and stored 1,000,000 unique two-member posts in 369 seconds with the activity and reply indexes enabled. It used a single channel, a common signed creation time and short synthetic bodies. All posts started separate topics. Other development workloads ran concurrently.

| Operation | Median | p95 |
| --- | ---: | ---: |
| Five verified posts | 0.92 ms | 3.69 ms |
| Five verified topics | 1.07 ms | 5.31 ms |

These are local Go calls on a warm archive. The separate PostgreSQL test took a mean of 0.77 ms per 100-packet tail read over loopback after seeding one million synthetic packets. The two tests isolate different costs. Neither measures full Optio request latency, an arbitrary text search, large rosters, heavily nested threads or 10,000 simultaneous readers.
