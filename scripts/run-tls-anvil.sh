#!/usr/bin/env bash
# run-tls-anvil.sh: run TLS-Anvil (github.com/tls-attacker/TLS-Anvil,
# Apache License 2.0) against stock crypto/tls and against ivory, in the
# server and the client role, and compare the results.
#
# Usage: scripts/run-tls-anvil.sh <workdir> [runs]
#
# Runs (default: all):
#   server-stock      stock go, P-256 identity (the baseline)
#   server-nist       ivory build, P-256 identity, no Brainpool
#   server-brainpool  ivory build, brainpoolP256r1 identity, Brainpool groups
#   server-mixed      as server-brainpool, with a P-256 identity second
#   client-stock      stock go client (the baseline)
#   client-nist       ivory build, default client
#   client-brainpool  ivory build, Brainpool groups and schemes offered
#
# The peer is interop/testdata/anvil/peer, built once without and once
# with the ivory overlay (profile core); as a server it sends no session
# tickets (see the peer for why). TLS-Anvil runs from its Docker
# image (pinned by digest) with host networking, at strength 1, and
# writes to <workdir>/<run>/results; the peer's log goes to
# <workdir>/<run>/peer.log. A run takes 3 to 10 minutes. Afterwards the
# compare tool prints the tests whose result differs from the baseline of
# the same role and checks them against interop/testdata/anvil/expected.txt
# (exit status 1 on a difference). Ports: $ANVIL_PORT (the TLS port,
# default 8443) and $ANVIL_TRIGGER_PORT (the client trigger, 8090), on
# 127.0.0.1.
set -euo pipefail

work=${1:?usage: run-tls-anvil.sh <workdir> [runs]}
shift
runs=("$@")
if [ ${#runs[@]} -eq 0 ]; then
	runs=(server-stock server-nist server-brainpool server-mixed client-stock client-nist client-brainpool)
fi
image=ghcr.io/tls-attacker/tlsanvil@sha256:29015a008c0def6e5ac495f9ac3d4d7f250dc8f7d0d393633f2f37c45245c4c2 # v1.5.3
port=${ANVIL_PORT:-8443}
trigger_port=${ANVIL_TRIGGER_PORT:-8090}
repo=$(cd "$(dirname "$0")/.." && pwd)

mkdir -p "$work"
work=$(cd "$work" && pwd)

"$repo/scripts/ivory-overlay" build -profile core > /dev/null
eval "$("$repo/scripts/ivory-overlay" env -profile core)"
(cd "$repo" && go build -o "$work/peer-ivory" ./interop/testdata/anvil/peer)
(cd "$repo" && GOFLAGS='' go build -o "$work/peer-stock" ./interop/testdata/anvil/peer)
docker pull -q "$image" > /dev/null

peer=
stop_peer() {
	if [ -n "$peer" ]; then
		kill "$peer" 2> /dev/null || true
		wait "$peer" 2> /dev/null || true
		peer=
	fi
}
trap stop_peer EXIT

for run in "${runs[@]}"; do
	role=${run%%-*}
	variant=${run#*-}
	bin=$work/peer-ivory
	if [ "$variant" = stock ]; then
		bin=$work/peer-stock
		variant=nist
	fi
	out=$work/$run
	rm -rf "$out"
	mkdir -p "$out"
	echo "run-tls-anvil: $run"
	case $role in
	server)
		"$bin" -mode server -variant "$variant" -pki "$repo/testdata/pki" \
			-listen "127.0.0.1:$port" > "$out/peer.log" 2>&1 &
		peer=$!
		args=(server -connect "127.0.0.1:$port" -server_name localhost)
		;;
	client)
		"$bin" -mode client -variant "$variant" -connect "127.0.0.1:$port" \
			-trigger "127.0.0.1:$trigger_port" > "$out/peer.log" 2>&1 &
		peer=$!
		args=(client -port "$port" -triggerScript curl -sS -o /dev/null "http://127.0.0.1:$trigger_port/trigger")
		;;
	*)
		echo "run-tls-anvil: unknown run $run" >&2
		exit 2
		;;
	esac
	sleep 1
	if ! kill -0 "$peer" 2> /dev/null; then
		echo "run-tls-anvil: the peer of $run didn't start:" >&2
		cat "$out/peer.log" >&2
		exit 1
	fi
	docker run --rm --network host -v "$out:/output" "$image" \
		-disableTcpDump -strength 1 -parallelHandshakes 4 -identifier "$run" \
		-outputFolder /output/results "${args[@]}" > "$out/anvil.log" 2>&1
	stop_peer
done

(cd "$repo" && GOFLAGS='' go run ./interop/testdata/anvil/compare -expected interop/testdata/anvil/expected.txt "$work")
