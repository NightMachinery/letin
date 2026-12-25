#!/bin/sh
# Runs every test in its own process, all at once, each with its own time limit.
set -eu
cd "$(dirname "$0")"
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
go vet ./...
go test -race ./cmd/... &
menu=$!
go test -race -c -o "$out/t" ./internal/core
fail=0 jobs=
for t in $("$out/t" -test.list .); do
	(
		code=0
		(cd internal/core && exec "$out/t" -test.run "^$t\$" -test.v -test.timeout "${LIMIT:-45s}") >"$out/$t.log" 2>&1 || code=$?
		echo "$code" >"$out/$t.code"
	) &
	jobs="$jobs $!"
done
wait $jobs
for c in "$out"/*.code; do
	n=$(basename "$c" .code)
	if [ "$(cat "$c")" = 0 ]; then
		grep -h '^--- ' "$out/$n.log"
	else
		fail=1
		echo "=== FAILED $n"
		grep -vE '^(goroutine |created by|	/opt|internal/poll|net\.|sync\.|runtime\.)' "$out/$n.log" | head -"${LINES_SHOWN:-25}"
	fi
done
wait "$menu" || fail=1
exit $fail
