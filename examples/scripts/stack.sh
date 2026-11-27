#!/usr/bin/env bash
# Starts and stops the two-node v0.4 test stack that the example scripts use.
#   Node A  fiduciary (DF)   http://localhost:8082
#   Node B  processor (DP)   http://localhost:8083
# Each node has its own Postgres and a mock responder. Both read their registry, trust root and profile from
# $STATE_DIR/registry, which 02-identity-and-registry.sh writes.
#
# Usage:  ./stack.sh up | down | reset | status
#   up      start both nodes (builds nothing: set DX_IMAGE, default tsi-dx-node:v0.4-dev, build it first)
#   down    stop both nodes, keep their data
#   reset   stop both nodes and delete THEIR 0.4 volumes (dx_v04_*) and the script state; nothing else is touched
#
# Build the image first, from the repository root:
#   mvn -q package -DskipTests && docker build -t tsi-dx-node:v0.4-dev .
# The Docker network must exist once:  docker network create tsi-p2p-net
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
command -v docker >/dev/null 2>&1 || die "docker not found"
ROOT="$(cd "$EXAMPLES_DIR/../.." && pwd)"
IMAGE="${DX_IMAGE:-tsi-dx-node:v0.4-dev}"
mkdir -p "$STATE_DIR/registry"   # created here, as you, so the read-only bind mount is not root-owned

compose() {   # a|b args...
  local n="$1"; shift
  ( cd "$ROOT" && DX_REGISTRY_DIR="$STATE_DIR/registry" DX_PG_VOLUME="dx_v04_${n}_postgres" DX_EXPORT_VOLUME="dx_v04_${n}_reports" \
      IMAGE_NAME="$IMAGE" docker compose -f docker-compose.yml -f docker-compose.p2p.yml -f docker-compose.v04.yml \
      --project-name "node-$n" --env-file ".env.node-$n" "$@" )
}

case "${1:-status}" in
  up)
    docker network inspect tsi-p2p-net >/dev/null 2>&1 || docker network create tsi-p2p-net >/dev/null
    docker image inspect "$IMAGE" >/dev/null 2>&1 || die "Image $IMAGE not found. Build it first (see the header of this script)."
    step "Starting Node A and Node B ($IMAGE)"
    compose a up -d >/dev/null 2>&1 || { compose a up -d; die "Node A failed to start"; }
    compose b up -d >/dev/null 2>&1 || { compose b up -d; die "Node B failed to start"; }
    # The mock responder reads test/mock_responder.py once at start; restart it so an updated file takes effect.
    compose a restart mock-responder >/dev/null 2>&1; compose b restart mock-responder >/dev/null 2>&1
    for u in "$NODE_A_URL" "$NODE_B_URL"; do
      wait_for curl -fsS -o /dev/null "$u/index.html" || die "$u did not come up"
    done
    ok "Both nodes answer"
    ;;
  down)  compose a down; compose b down ;;
  reset)
    compose a down -v; compose b down -v
    rm -rf "$STATE_DIR"; ok "Stack stopped; 0.4 volumes and script state removed" ;;
  status) docker ps --filter "name=node-a" --filter "name=node-b" --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}' ;;
  *) die "Usage: $0 up|down|reset|status" ;;
esac
