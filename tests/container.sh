#!/usr/bin/env bash
set -euo pipefail

image=${1:?supply the image to test}
config=$(mktemp -d)
state=$(docker volume create)
container=""
cleanup() {
    if [[ -n "$container" ]]; then docker rm --force "$container" >/dev/null; fi
    docker volume rm "$state" >/dev/null
    rm -rf "$config"
}
trap cleanup EXIT

# An empty manifest produces a known coverage error without making external requests.
port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
cat > "$config/config.toml" <<EOF
database = "/var/lib/domainor/state.sqlite"
edge_interval_seconds = 60
edge_manifest = "edge.json"
[health]
kind = "http"
listen = "127.0.0.1:$port"
EOF
printf '{}\n' > "$config/edge.json"
chmod 755 "$config"
chmod 644 "$config/config.toml" "$config/edge.json"
mounts=(--read-only --cap-drop ALL --security-opt no-new-privileges
    --mount "type=bind,src=$config,dst=/etc/domainor,readonly"
    --mount "type=volume,src=$state,dst=/var/lib/domainor")

[[ $(docker image inspect --format '{{.Config.User}}' "$image") == '65532:65532' ]]
revision=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")
container=$(docker run --detach --network host "${mounts[@]}" "$image")
for ((attempt=0; attempt<40; attempt++)); do
    status=$(curl --silent --max-time 1 --output "$config/health.json" --write-out '%{http_code}' \
        "http://127.0.0.1:$port/healthz") || status=000
    if [[ $status == 503 ]] && jq -e '.checks.edge.status == "coverage_lost"' "$config/health.json" >/dev/null; then
        docker stop --time 5 "$container" >/dev/null
        [[ $(docker inspect --format '{{.State.ExitCode}}' "$container") == 0 ]]
        logs=$(docker logs "$container" 2>&1)
        grep -Fx "domainor starting commit=${revision:-unknown}" <<< "$logs"
        # The journal must survive the server container stopping.
        docker run --rm --network none "${mounts[@]}" "$image" findings /etc/domainor/config.toml |
            jq -e 'any(.[]; .check == "edge" and .coverage_error and .finding.code == "manifest_target_limit")' >/dev/null
        exit 0
    fi
    if [[ $(docker inspect --format '{{.State.Running}}' "$container") != true ]]; then break; fi
    sleep 0.25
done
docker logs "$container" >&2
exit 1
