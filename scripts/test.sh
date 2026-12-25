#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
test -z "$(gofmt -l .)" || { gofmt -l .; exit 1; }
go vet ./...
go test -race -cover ./...
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o bin/motepost ./cmd/motepost
bin/motepost demo
bin/motepost pq demo
bin/motepost board demo
python3 discovery/test_discovery.py
python3 clients/test_interop.py ./bin/motepost
uv run interop/check.py ./bin/motepost
python3 clients/test_neural_profiles.py
python3 clients/test_neural.py ./bin/motepost
uv run --python 3.13 interop/pq_check.py ./bin/motepost
