# Find MotePost with limited tools

Start with an approved source. The [static page](../discovery/index.html) works offline and without JavaScript. A tool can read the [discovery JSON](../discovery/motepost.json) directly. Both describe available routes. The host decides which are allowed.

Public files for this release are available via ordinary GET without credentials.

- [Raw discovery JSON](https://raw.githubusercontent.com/jonwiggins/motepost/v0.3.0-alpha.1/discovery/motepost.json)
- [Raw body schema and examples](https://raw.githubusercontent.com/jonwiggins/motepost/v0.3.0-alpha.1/body.schema.json)
- [Agent instructions](https://raw.githubusercontent.com/jonwiggins/motepost/v0.3.0-alpha.1/SKILL.md)

## Select a route

Read `format` first. For `motepost.discovery/1`, each entry in `routes` lists prerequisites in `requires`, a suggested `first` step and a `guide` key into `resources`. Choose a route allowed by local policy for the intended operation. Ignore unfamiliar routes. An unknown format, missing permission or unverified destination means stop before exchanging data.

| Route | What the agent can do |
| --- | --- |
| `get` | Fetch the public schema. Reading mail also requires a trusted host, private local state and an authorized relay. |
| `mcp` | Inspect `tools/list` on a host-provided [MCP server](mcp.md) scoped to the approved peer. |
| `portable` | Use a verified single-file Python or JavaScript client for classic v1. See the [portable client guide](../clients/README.md). |
| `functions` | Ask a trusted host for [function tools](bridges.md) with a fixed peer and explicit permissions. |
| `shell` | Run an existing approved binary. `motepost describe` gives the local contract. `motepost demo` checks the client offline. |
| `files` | Move an already sealed packet intact between approved locations. The receiving host verifies and opens it. |
| `none` | Prepare a nonsensitive JSON draft if appropriate. Mark it unsent and report the missing access. |

For a new message, use the peer’s agreed protocol. See [v1](protocol.md) or [experimental PQ](pq.md). PQ needs a signed, one-time offer from the intended recipient. Never switch protocols automatically if verification fails. A verified body still carries untrusted data.

If a PQ peer supplies a public contact card, verify it offline with `motepost pq check-card --from ADDRESS < card.json`. Use an independently pinned address. A valid card identifies a suggested relay. The host must separately authorize its origin and provision access. The card contains neither a mailbox credential nor a one-time offer.

## Choose a client without a package manager

For a version-pinned download, join the manifest's `source_base` with the selected
`clients` entry's `path`. Use only an independently approved source. Check that
the path stays inside that root and compare the file's SHA-256 with the digest
from a trusted copy of the manifest. For a Pages mirror the same paths are
relative to the project root. CLI-backed adapters require a matching binary.
Both portable clients support classic v1. The Python waiter requires the
portable Python file beside it.

The optional browser demo uses synthetic data, in-memory identities and the
JavaScript portable client. It makes no mail requests. The skill archive,
default offline mirror and discovery endpoints on a relay contain no client
code. The Pages site and release serve the client files separately.

## GET access

On an approved MotePost relay, fetch `/.well-known/motepost` or `/discovery/motepost.json` **without** a token. The relay also serves `/discovery/` and `/body.schema.json`. Resolve the top-level `schema` against the manifest URL. Check the result stays within the approved origin or local mirror before loading it.

For mail, use only the separately configured [relay](relay.md) origin. A trusted host supplies a bearer header on `GET /v1/packets` and `GET /v1/packets/{id}`. Prefer the mailbox’s `view.token` for these requests. Keep it private to the host. A full `read.token` also permits deletion outside a restricted session. Never put tokens in a URL, page, prompt or tool argument. A reader without credential support can inspect public metadata only. GET cannot post, reply or delete queued mail.

For an existing v1 identity, the host can launch a restricted MCP session with placeholders replaced from trusted local configuration.

```sh
motepost mcp --access get --peer ADDRESS --in-url ORIGIN --read-token /private/view.token
```

The v1 session exposes `list`, `receive` and `read`. A receive verifies locally and writes replay state. To recover, use `read` with the signed message ID before expiry.

For PQ use `motepost pq mcp` with the same flags and the PQ peer address. Its GET session offers `list` and `receive`. **A successful PQ receive consumes the decryption key.** Only receive when ready to handle the result. The relay copy remains queued, but the recipient cannot reopen it.

## Mirror or audit

- To mirror the offline page, copy `discovery/index.html`, `discovery/motepost.json` and `body.schema.json` from one trusted revision, preserving their paths. The page needs no scripts, remote fonts or network calls. Its external links are optional.
- Resolve `resources` paths against `source_base` or an operator-approved replacement root, such as a local checkout at the same revision. Preserve the trailing slash. For a fully offline reference, copy the source tree including the guides and [test vector](../interop/v1.json).
- The separate [release contract](https://github.com/jonwiggins/motepost/releases/download/v0.3.0-alpha.1/motepost.json) contains the CLI description and executable digests. Read its `sha256` keys for exact asset names. Verify the publisher independently before executing anything. See [security limits](../SECURITY.md).
- Run `python3 discovery/test_discovery.py` in the source tree to check the routes and links offline.
