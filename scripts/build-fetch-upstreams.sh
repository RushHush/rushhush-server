#!/usr/bin/env bash
set -euo pipefail

GOOS="${1:-linux}"
GOARCH="${2:-amd64}"
ONLY="${3:-easytier}"
VERSION="${4:-latest}"
MIRROR="${MIRROR:-}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
VENDOR_DIR="$REPO_ROOT/upstreams/${GOOS}-${GOARCH}"
mkdir -p "$VENDOR_DIR"

ARGS=(run ./cmd/rushhush-server update --os "$GOOS" --arch "$GOARCH" --only "$ONLY" --version "$VERSION" --dest "$VENDOR_DIR")
if [[ -n "$MIRROR" ]]; then
  ARGS+=(--mirror "$MIRROR")
fi

(cd "$REPO_ROOT" && GOTOOLCHAIN=local go "${ARGS[@]}")
