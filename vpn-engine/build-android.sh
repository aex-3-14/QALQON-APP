#!/bin/sh
# Run with Go 1.26.4+, JDK 21, ANDROID_HOME (SDK 36), ANDROID_NDK_HOME (r27d).
set -eu
cd "$(dirname "$0")"
tools=$(mktemp -d)
trap 'rm -rf "$tools"' EXIT
GOBIN="$tools" go install golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
export PATH="$tools:$PATH"
go test ./...
GOFLAGS=-buildvcs=false gomobile bind -target android/arm64,android/arm -androidapi 26 -trimpath \
    -ldflags="-s -w -extldflags=-Wl,-z,max-page-size=16384" -o "$tools/relay.aar" .
mkdir -p ../app/libs
cp "$tools/relay.aar" ../app/libs/relay.aar
