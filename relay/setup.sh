#!/bin/sh
# Sets up or updates a letin relay on a Linux server with Docker. Needs no root,
# only the right to use Docker. Run it again to update; the relay keeps its
# identity and its list.
#
#   sh setup.sh --admin 'ecdsa-sha2-nistp384 AAAA... laptop' [--admin KEY]... \
#               [--port 7022] (--version v0.1.0 --sha256 HASH | --binary FILE)
#
# --admin is the public key of a machine that may make invites (letin key).
# Give all of them each time: the list is replaced.
set -eu

port=7022 version='' sha='' binary='' admins='' nl='
'
while [ $# -gt 0 ]; do
	case $1 in
	--admin) admins="$admins$2$nl" ;;
	--port) port=$2 ;;
	--version) version=$2 ;;
	--sha256) sha=$2 ;;
	--binary) binary=$2 ;;
	*) echo "unknown option $1" >&2; exit 2 ;;
	esac
	shift 2
done
[ -n "$admins" ] || { echo "give at least one --admin key" >&2; exit 2; }

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
here=$(cd "$(dirname "$0")" && pwd)
mkdir "$dir/data"
printf '%s' "$admins" >"$dir/data/admins"
chmod 700 "$dir/data"
chmod 600 "$dir/data/admins"
cp "$here/Dockerfile" "$dir/"

if [ -n "$binary" ]; then
	cp "$binary" "$dir/letin"
else
	[ -n "$version" ] && [ -n "$sha" ] || { echo "give --version and --sha256, or --binary" >&2; exit 2; }
	case $(uname -m) in
	x86_64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	*) echo "no release for $(uname -m)" >&2; exit 1 ;;
	esac
	f=letin_${version#v}_linux_$arch.tar.gz
	curl -fsSL -o "$dir/$f" "https://github.com/NightMachinery/letin/releases/download/$version/$f"
	echo "$sha  $dir/$f" | sha256sum -c - >/dev/null
	tar -xzf "$dir/$f" -C "$dir" letin
fi
chmod 755 "$dir/letin"

docker build -q -t letin-relay "$dir" >/dev/null
docker network inspect letin-relay >/dev/null 2>&1 || docker network create letin-relay >/dev/null
docker volume create letin-relay >/dev/null # filled from the image on first use

# The new list of admins, for a volume that already exists.
docker rm -f letin-relay-new >/dev/null 2>&1 || true
docker create --name letin-relay-new -v letin-relay:/data letin-relay >/dev/null
tar -C "$dir/data" --owner=65532 --group=65532 --mode=600 -cf - admins | docker cp -a - letin-relay-new:/data
docker rm letin-relay-new >/dev/null

docker rm -f letin-relay >/dev/null 2>&1 || true
docker run -d --name letin-relay --restart unless-stopped \
	--network letin-relay -p "$port:7022" -v letin-relay:/data \
	--read-only --cap-drop ALL --security-opt no-new-privileges \
	--memory 128m --memory-swap 128m --pids-limit 128 --cpus 0.5 \
	--log-opt max-size=1m --log-opt max-file=2 \
	letin-relay >/dev/null

sleep 1
[ "$(docker inspect -f '{{.State.Running}} {{.RestartCount}}' letin-relay)" = 'true 0' ] || {
	docker logs --tail 20 letin-relay >&2
	exit 1
}
echo "The relay runs on port $port. Its fingerprint:"
docker logs letin-relay 2>&1 | grep -m1 '^SHA256:'
