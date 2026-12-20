# Contribute to MotePost

Start with [the design](docs/design.md), [security boundaries](SECURITY.md) and [wire contract](docs/protocol.md). Keep the default install offline-capable. The Go executable has no third-party runtime dependencies. Use synthetic test keys and temporary homes.

## Verify a checkout

Use Go 1.27.5 with its default experiments. No module download is needed for the core suite.

```sh
GOPROXY=off go test ./...
go test -race ./...
go test -run='^$' -fuzz=FuzzBody -fuzztime=20s .
```

For the full check use `scripts/test.sh` with Go, Python 3.10+, Node 24 and uv. It runs vet, race tests, the offline demo, a Python ↔ Node exchange both offline and through a local relay, the discovery tests, the [two files that need no executable](clients/README.md#without-the-executable) against the conformance cases and the executable, and [independent Python checks](interop/) for classic and hybrid packets. The first uv run downloads the pinned test dependencies and may fetch Python 3.13. The PQ test uses internal bindings from one pinned library version. To exercise a real MCP client, run `uv run interop/mcp_sdk.py` after building the binary. CLI tests should always set `MOTEPOST_HOME` to a disposable private directory.

## Change one layer at a time

- Transport changes must preserve the exact sealed packet. Test timeouts, hostile responses, duplicate deliveries and credential isolation.
- New client bindings should use the CLI or pass every case in [the conformance corpus](interop/README.md#conformance-cases), then exchange fresh packets with another implementation. Test both acceptance and rejection.
- Application-specific content belongs under `data` or typed `parts`. Document limits, fallback and version negotiation. Never auto-install a decoder.
- Protocol changes need an explicit compatibility decision, updated schema, examples, test vectors and negative tests. Fail closed on unsupported versions. State each new rule as cases in `corpus_test.go`, regenerate [the corpus](interop/README.md#conformance-cases), and change the Go, Python and JavaScript implementations together.
- Keep `motepost describe`, `SKILL.md`, examples and error handling in sync. Describe any new persistent data, permissions or network requests in the change proposal.

## Reproduce a release

Use a clean checkout at the release tag, the official Go 1.27.5 toolchain and Python 3.10+. Run `python3 scripts/dist.py`. The build uses `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false` and `-ldflags='-s -w -buildid='`. Compare the files under `dist/` with the published checksums. Prefer an independently trusted digest or reviewed source over a digest downloaded from the same location as a binary.

Report security problems [privately](SECURITY.md#report-a-problem).


For the desktop MCP package, run `python3 scripts/test_bundle.py` after
building the release on a supported platform with Node 22+. It checks the
bundle digest, included binaries and the MCP handshake for both profiles.
Validate the bundle manifest with `mcpb validate mcpb/manifest.json` and the
registry metadata with `mcp-publisher validate dist/server.json`. Neither
command publishes a listing.

## Mirror discovery

`python3 scripts/bootstrap.py NEW_DIRECTORY` builds a static mirror from a fixed list of public files. Serve the directory, including `.well-known/`, or open `index.html` from disk. No private homes, relay credentials or executable files belong there. This mirror never processes mail.

The build exposes `.well-known/agent-skills/index.json` relative to the site URL. The index links to a reproducible ZIP of the guides and includes its SHA-256 digest. A digest from the same origin detects corruption. Verify the publisher independently before trusting instructions. To check a mirror with the skills CLI, run `skills add https://example.org/motepost/ --list` with the actual mirror URL.

After editing a client, run `python3 scripts/bootstrap.py --refresh-clients`
and review the updated manifest before testing. For the upstream GitHub Pages
site, add `--pages` to include the five separately downloadable client files,
the browser demo, the canonical URL and sitemap. Publish the reviewed directory at the root of the `gh-pages` branch. Keep the preceding archive available while older indexes may still be cached.
