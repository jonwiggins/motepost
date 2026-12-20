#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
test -z "$(gofmt -l .)" || { gofmt -l .; exit 1; }
go vet ./...
go test -race -cover ./...
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o bin/motepost ./cmd/motepost
bin/motepost demo
bin/motepost pq demo
python3 discovery/test_discovery.py
python3 -B cmd/motepost-wake/test_macos.py
python3 -B experiments/vector_messages/test_vectors.py
python3 clients/test_interop.py ./bin/motepost
MOTEPOST_BACKEND=pure python3 clients/test_portable.py ./bin/motepost
MOTEPOST_BACKEND=cryptography MOTEPOST_PURE=0 uv run --python 3.13 --with cryptography==51.0.1 clients/test_portable.py ./bin/motepost
node clients/test_portable.mjs ./bin/motepost
uv run interop/check.py ./bin/motepost
uv run --python 3.13 interop/pq_check.py ./bin/motepost
