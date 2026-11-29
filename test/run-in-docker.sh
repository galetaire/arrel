#!/usr/bin/env bash
# Unit and API tests inside the image, where Knot is installed (on a machine
# without Knot, `npm test` in docker/web skips the tests that need it).
set -eu
export MSYS_NO_PATHCONV=1
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
hostpath() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else echo "$1"; fi; }
VERSION="$(sed -n 's/^version: "\(.*\)"/\1/p' "$ROOT/arrel-dns/umbrel-app.yml")"
IMAGE="ghcr.io/galetaire/arrel:$VERSION"
[ "${SKIP_BUILD:-}" = 1 ] || docker build -q -t "$IMAGE" "$(hostpath "$ROOT/docker")" >/dev/null
docker run --rm --entrypoint su-exec -v "$(hostpath "$ROOT/docker/web"):/w:ro" -w /w "$IMAGE" node node --test "test/*.test.js"
