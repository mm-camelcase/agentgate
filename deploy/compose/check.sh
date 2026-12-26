#!/usr/bin/env bash
# Builds the image, starts it with a throwaway config and token, and checks
# the separation that README-M6.md claims. Needs Docker, curl and openssl.
# Uses no AWS account. Removes everything it started.
set -euo pipefail
cd "$(dirname "$0")"

# Inside the repo, because Docker Desktop cannot mount files from /tmp in WSL.
work=$(mktemp -d "$PWD/.check.XXXXXX")
export AWSGW_CONFIG="$work/awsgw.yaml" AWSGW_PORT="${AWSGW_PORT:-18787}"
export COMPOSE_PROJECT_NAME="agentgate-check-$$"
url="http://127.0.0.1:$AWSGW_PORT"
cleanup() {
	docker compose down --volumes --timeout 8 >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT
trap 'echo "FAIL check.sh stopped at line $LINENO"' ERR

fail() { echo "FAIL $1"; docker compose logs --tail 20 gateway || true; exit 1; }
# check <description> <got> <want>
check() { if [ "$2" = "$3" ]; then echo "PASS $1"; else fail "$1: got '$2', want '$3'"; fi; }

token=$(openssl rand -hex 32)
hash=$(printf '%s' "$token" | openssl dgst -sha256 -r | cut -d' ' -f1)
sed "s/\"0\{64\}\"/\"$hash\"/" example.awsgw.yaml >"$AWSGW_CONFIG"
chmod 755 "$work"; chmod 644 "$AWSGW_CONFIG"

docker compose build --quiet
docker compose up --detach >"$work/up" 2>&1 || { cat "$work/up"; exit 1; }
for _ in $(seq 50); do
	docker compose logs gateway 2>/dev/null | grep -q "mcp http server listening" && break
	sleep 0.2
done

# post <token> <session> <body>: prints the body, then the status on its own line.
post() {
	curl --silent --max-time 30 --dump-header "$work/headers" --write-out '\n%{http_code}' \
		-H "Authorization: Bearer $1" ${2:+-H "Mcp-Session-Id: $2"} \
		-H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
		--data "$3" "$url"
}
gateway() { docker compose exec -T gateway /usr/local/bin/agentgate "$@" --config /etc/awsgw/awsgw.yaml </dev/null; }

init='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"check","version":"0"}}}'
restart='{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ecs.restart_service","arguments":{"account":"123456789012","region":"eu-west-1","cluster":"c","service":"s"}}}'

id=$(docker compose ps --quiet gateway)
check "runs as a user that is not root" "$(docker inspect -f '{{.Config.User}}' "$id")" "65532:65532"
check "root filesystem is read-only" "$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$id")" "true"
check "drops every capability" "$(docker inspect -f '{{.HostConfig.CapDrop}}' "$id")" "[ALL]"
check "published on loopback only" "$(docker inspect -f '{{(index (index .HostConfig.PortBindings "8080/tcp") 0).HostIp}}' "$id")" "127.0.0.1"
check "has no shell" "$(docker compose exec -T gateway /bin/sh -c true >/dev/null 2>&1 && echo yes || echo no)" "no"
check "image holds no config or credential file" \
	"$(docker export "$id" | tar -t | grep -cE '(^|/)(\.env|credentials|example\.awsgw\.yaml)$|\.db$|_test\.go$' || true)" "0"

check "a wrong token is refused" "$(post wrong '' "$init" | tail -1)" "401"
check "the agent's token is accepted" "$(post "$token" '' "$init" | tail -1)" "200"
session=$(tr -d '\r' <"$work/headers" | awk 'tolower($1)=="mcp-session-id:"{print $2}')

post "$token" "$session" "$restart" >"$work/call" &
call=$!
approval=""
for _ in $(seq 50); do
	approval=$(gateway approvals list 2>/dev/null | cut -f1)
	[ -n "$approval" ] && break
	sleep 0.2
done
[ -n "$approval" ] || fail "a mutating call waits for approval"
echo "PASS a mutating call waits for approval"
gateway approvals deny "$approval" --reason "check" >/dev/null
wait "$call"
check "a denied call does not run" "$(grep -c approval_denied "$work/call")" "1"
check "no credential was issued" "$(gateway audit list --type CREDENTIAL_ISSUED 2>/dev/null | wc -l | tr -d ' ')" "0"
check "the logs do not hold the token" "$(docker compose logs gateway 2>/dev/null | grep -c "$token" || true)" "0"

docker compose restart --timeout 8 gateway >/dev/null 2>&1
check "the audit log survives a restart" "$(gateway audit verify | cut -d: -f1)" "chain OK"
check "the stop was clean" "$(gateway audit list --type SYSTEM_STOP 2>/dev/null | wc -l | tr -d ' ')" "1"
echo "all checks passed"
