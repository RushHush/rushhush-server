#!/usr/bin/env bash
set -euo pipefail

GOOS="${1:-linux}"
GOARCH="${2:-amd64}"
VERSION="${3:-0.1.0-dev}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
WEB_ROOT="$REPO_ROOT/../rushhush-web"
DOCS_ROOT="$REPO_ROOT/../rushhush-docs"

echo "=== 1. Building rushhush-web -> internal/webui/dist ==="
(cd "$WEB_ROOT" && pnpm build)

BUNDLE="rushhush-server-${VERSION}-${GOOS}-${GOARCH}"
STAGE="$REPO_ROOT/dist/$BUNDLE"
rm -rf "$STAGE"
mkdir -p "$STAGE"

EXT=""
[[ "$GOOS" == "windows" ]] && EXT=".exe"

echo "=== 2. Cross-compiling rushhush-server ($GOOS/$GOARCH) ==="
(cd "$REPO_ROOT" && GOTOOLCHAIN=local CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" \
  go build -ldflags="-s -w" -o "$STAGE/rushhush-server${EXT}" ./cmd/rushhush-server)

cp "$DOCS_ROOT/deploy/config.example.yaml" "$STAGE/config.example.yaml"
cp "$DOCS_ROOT/THIRD_PARTY_NOTICES.md" "$STAGE/THIRD_PARTY_NOTICES.md"

VENDOR="$REPO_ROOT/vendor/${GOOS}-${GOARCH}"
for bin in livekit-server easytier-core; do
  if [[ -f "$VENDOR/${bin}${EXT}" ]]; then
    cp "$VENDOR/${bin}${EXT}" "$STAGE/${bin}${EXT}"
    chmod +x "$STAGE/${bin}${EXT}"
    echo "  bundled sidecar: ${bin}${EXT}"
  else
    echo "  [note] ${bin}${EXT} not found in $VENDOR"
  fi
done

OUT="$REPO_ROOT/dist/${BUNDLE}.tar.gz"
tar -C "$REPO_ROOT/dist" -czf "$OUT" "$BUNDLE"
echo "=== Done: $OUT ==="
