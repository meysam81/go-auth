#!/usr/bin/env bash
# Starts a Redis server for the tests of redisstore, reachable from this machine
# only, and waits until it answers.
#
#   .github/redis-server.sh single|cluster <image> [port]
#
# "cluster" is one node that holds every slot. The port is 6379 when absent; a
# cluster takes one of at most 55535. The container is redisstore-<topology>, and
# the cluster has a network of its own of that name; remove both when you are done:
#
#   docker rm -f redisstore-single redisstore-cluster
#   docker network rm redisstore-cluster
#
# The server runs in a step and not as a service container, which takes no flags.
set -euo pipefail

topology=${1-} image=${2-} port=${3-6379}
name=redisstore-$topology
args=(--port "$port" --save "" --maxmemory-policy noeviction)
options=(--publish "127.0.0.1:$port:$port")
case $topology in
single) ready=PONG want=0 ask=(PING) ;;
cluster)
  # Redis 8 starts in cluster mode only when it is told that untrusted hosts do not
  # reach the bus port. Nothing else is on this network and the port is not published.
  args+=(--cluster-enabled yes --cluster-announce-ip 127.0.0.1 --cluster-bus-port-protected-mode no)
  docker network create "$name" >/dev/null
  options+=(--network "$name")
  ready=cluster_state:ok want=1 ask=(CLUSTER INFO)
  ;;
*)
  echo "usage: $0 single|cluster <image> [port]" >&2
  exit 2
  ;;
esac

cli() { docker exec "$name" redis-cli -p "$port" "$@" 2>&1 | tr -d '\r'; }

# until_answers <text> <command...> waits for a line of the answer.
until_answers() {
  local text=$1 answer
  shift
  for _ in $(seq 60); do
    answer=$(cli "$@" || true)
    if grep -qx "$text" <<<"$answer"; then
      return
    fi
    sleep 0.5
  done
  echo "::error::$name does not answer $text after 30 seconds: $answer"
  docker logs "$name"
  exit 1
}

docker run --detach --name "$name" "${options[@]}" "$image" redis-server "${args[@]}" >/dev/null
until_answers PONG PING
if [ "$topology" = cluster ]; then
  cli CLUSTER ADDSLOTSRANGE 0 16383
fi
until_answers "$ready" "${ask[@]}"
until_answers "cluster_enabled:$want" INFO cluster
cli INFO server | grep '^redis_version'
