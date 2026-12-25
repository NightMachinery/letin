#!/bin/sh
# Builds every release file into dist/. Needs a Mac, for the menu bar icon.
#   ./release.sh v0.1.0
set -eu
cd "$(dirname "$0")"
v=${1:?version, such as v0.1.0}
rm -rf dist/release
mkdir -p dist/release
flags="-s -w -X github.com/NightMachinery/letin/internal/core.Version=$v"
one() {
	os=$1 arch=$2 d=dist/release/$1-$2
	mkdir "$d"
	GOOS=$os GOARCH=$arch CGO_ENABLED=0 go build -trimpath -ldflags "$flags" -o "$d/letin" ./cmd/letin
	files=letin
	if [ "$os" = darwin ]; then
		case $arch in amd64) cc='clang -arch x86_64' ;; *) cc='clang -arch arm64' ;; esac
		GOOS=$os GOARCH=$arch CGO_ENABLED=1 CC="$cc" MACOSX_DEPLOYMENT_TARGET=14.0 \
			go build -trimpath -ldflags "$flags" -o "$d/letin-menubar" ./cmd/letin-menubar
		codesign -f -s - -i io.github.nightmachinery.letin "$d/letin"
		codesign -f -s - -i io.github.nightmachinery.letin.menubar "$d/letin-menubar"
		files='letin letin-menubar'
	fi
	# shellcheck disable=SC2086
	COPYFILE_DISABLE=1 tar --uid 0 --gid 0 --uname '' --gname '' -czf "dist/release/letin_${v#v}_${os}_$arch.tar.gz" -C "$d" $files
	rm -r "$d"
}
one darwin arm64 & a=$!
one darwin amd64 & b=$!
one linux amd64 & c=$!
one linux arm64 & e=$!
for p in $a $b $c $e; do wait "$p"; done
cd dist/release
shasum -a 256 letin_*.tar.gz >SHA256SUMS
cat SHA256SUMS
