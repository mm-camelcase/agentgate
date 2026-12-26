#!/usr/bin/env bash
# Runs agentgate and a stand-in agent in separate containers against a stand-in
# AWS, and asks you to approve or deny the agent's request.
#
#   ./demo.sh           you decide
#   ./demo.sh --check   denies one request, approves the next, checks both
#
# Needs Docker and openssl. Uses no AWS account. Removes everything it started.
set -euo pipefail
cd "$(dirname "$0")"
mode=${1:-ask}
case "$mode" in ask | --check) ;; *) echo "usage: demo.sh [--check]" >&2; exit 2 ;; esac

# Inside the repo, because Docker Desktop cannot mount files from /tmp in WSL.
work=$(mktemp -d "$PWD/.demo.XXXXXX")
export AWSGW_CONFIG="$work/awsgw.yaml" COMPOSE_PROJECT_NAME="agentgate-demo-$$"
AGENTGATE_TOKEN=$(openssl rand -hex 32)
export AGENTGATE_TOKEN
cleanup() {
	docker compose --profile agent down --volumes --timeout 5 >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT

fail() { echo "FAIL $1"; docker compose logs --tail 20 || true; exit 1; }
# Reads nothing, so it cannot swallow the answer you type.
gateway() { docker compose exec -T gateway /usr/local/bin/agentgate "$@" --config /etc/awsgw/awsgw.yaml </dev/null; }
changes() { docker compose logs fakeaws | grep -c 'call UpdateService' || true; }
# wait_log <service> <text>
wait_log() {
	for _ in $(seq 100); do
		docker compose logs "$1" 2>/dev/null | grep -q "$2" && return
		sleep 0.1
	done
	fail "$1 did not start"
}

hash=$(printf '%s' "$AGENTGATE_TOKEN" | openssl dgst -sha256 -r | cut -d' ' -f1)
sed "s/\"0\{64\}\"/\"$hash\"/" ../compose/example.awsgw.yaml >"$AWSGW_CONFIG"
chmod 755 "$work"; chmod 644 "$AWSGW_CONFIG"

echo "Building and starting the containers..."
docker compose --profile agent build --quiet
docker compose up --detach fakeaws >"$work/up" 2>&1 || { cat "$work/up"; exit 1; }
wait_log fakeaws "fakeaws ready"
docker compose up --detach gateway >"$work/up" 2>&1 || { cat "$work/up"; exit 1; }
wait_log gateway "mcp http server listening"

# request <approve|deny|ask>: runs the agent once and answers its request.
request() {
	local answer=$1 id="" before
	before=$(changes)
	docker compose run --rm -T agent >"$work/agent" 2>"$work/agent.err" &
	local agent=$!
	for _ in $(seq 150); do
		id=$(gateway approvals list 2>/dev/null | cut -f1)
		[ -n "$id" ] && break
		[ -n "$(jobs -r)" ] || break
		sleep 0.2
	done
	cat "$work/agent"
	[ -n "$id" ] || { cat "$work/agent.err"; fail "no request is waiting for approval"; }
	local shown
	shown=$(wc -l <"$work/agent")
	[ "$(changes)" = "$before" ] || fail "AWS was changed before anyone approved"

	echo
	echo "agentgate: this request is waiting for a person. AWS is unchanged."
	gateway approvals show "$id" | sed 's/^/    /'
	if [ "$answer" = ask ]; then
		read -r -p "Approve it? [y/N] " reply || reply=""
		case "$reply" in y | Y | yes) answer=approve ;; *) answer=deny ;; esac
	fi
	echo "person:    $(gateway approvals "$answer" "$id" --reason "demo")"
	echo
	wait "$agent" || { cat "$work/agent"; fail "the agent stopped with an error"; }
	tail -n "+$((shown + 1))" "$work/agent"
	echo "aws:   changes made for this request: $(($(changes) - before))"
	made=$(($(changes) - before))
}

if [ "$mode" = ask ]; then
	request ask
else
	request deny
	[ "$made" = 0 ] || fail "a denied request changed AWS"
	grep -q approval_denied "$work/agent" || fail "the agent was not told about the denial"
	echo; echo "--- again, approved this time"; echo
	request approve
	[ "$made" = 1 ] || fail "an approved request made $made changes, want 1"
fi

echo
echo "audit log: $(gateway audit verify)"
gateway audit list --limit 200 | cut -f3 | sort | uniq -c | sed 's/^/    /'
if docker compose logs 2>/dev/null | grep -qE "$AGENTGATE_TOKEN|demo-not-a-real|fake-short-lived"; then
	fail "a token or credential reached the logs"
fi
[ "$mode" = ask ] || echo "all checks passed"
