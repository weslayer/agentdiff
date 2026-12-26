#!/usr/bin/env bash
# Builds release binaries and their checksums into dist/.
set -euo pipefail
cd "$(dirname "$0")"
rm -rf dist
mkdir dist
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os=${target%/*} arch=${target#*/} ext=''
  [[ $os != windows ]] || ext=.exe
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags='-s -w' -o "dist/agentdiff_${os}_$arch$ext" .
done
cd dist
sha256sum -- * > SHA256SUMS
