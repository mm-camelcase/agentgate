# M6: MCP over HTTP

> The HTTP transport and the token per agent are covered by acceptance tests.
> The Dockerfile and the Compose file for the gateway are tested by
> `deploy/compose/check.sh`. None of these needs an AWS account.

## What this mode is for

With `serve --stdio` the agent starts the gateway, so the gateway inherits the
agent's user and environment. With `serve --http` the gateway is already
running and the agent connects with a token. The gateway can then run as a
different user or on a different host, with AWS credentials the agent never
has.

Before you rely on it:

- **Run the gateway as a user the agent cannot become.** Keep the config, the
  policies, the tool catalogue, the data directory and the AWS credentials
  readable by that user only. An agent whose user can use `sudo` or Docker can
  become any user on that host. Setting this up is your part: the gateway
  takes it as given.
- **Approve from the gateway's side.** An agent connected over HTTP is never
  sent an approval prompt, because it could answer the prompt itself. A call
  that needs approval waits until someone runs `agentgate approvals approve`
  or `deny` as the gateway's user.

## See it first

`deploy/demo/demo.sh` runs the gateway, a stand-in agent and a stand-in AWS in
separate containers, and asks you to approve or deny one request. The agent
shares no network with AWS. `demo.sh --check` answers for you, once with a deny
and once with an approve, and checks that only the approved one changed
anything. Neither uses an AWS account.

## 1. Make a token for each agent

```sh
openssl rand -hex 32                      # give this to the agent
printf '%s' "<the token>" | sha256sum     # put this in the gateway's config
```

## 2. Configure the gateway

```yaml
listen:
  addr: 127.0.0.1:8787
session_idle_timeout: 30m        # default; 0 means never
agents:
  - id: claude-code
    user_id: mark
    token_sha256: <64 lowercase hex characters>
```

The address comes from the config only. `agent_id` and `user_id` at the top
level still apply to the stdio and CLI modes, and `user_id` is still the name
recorded on approvals.

```sh
agentgate serve --http --config /path/to/awsgw.yaml
```

## 3. Connect Claude Code

`.mcp.json`, with the token in the agent's environment:

```json
{
  "mcpServers": {
    "awsgw": {
      "type": "http",
      "url": "http://127.0.0.1:8787",
      "headers": { "Authorization": "Bearer ${AGENTGATE_TOKEN}" },
      "timeout": 960000
    }
  }
}
```

`timeout` is in milliseconds. A call that needs approval waits for a person,
and Claude Code gives an HTTP server 60 seconds per request unless `timeout`
says otherwise. Set it above `approval_ttl_seconds`: 960000 covers the
default 15 minutes.

## Run it in a container

The Compose file runs the gateway in its own container, with its audit log in
a Docker volume and the policies and tool catalogue inside the image.

```sh
cd deploy/compose
cp example.awsgw.yaml awsgw.yaml      # then fill it in
docker compose up --build --detach
docker compose logs gateway
```

The container reads `awsgw.yaml` as uid 65532, so that user must be able to
read the file. It holds token hashes and role names, no secret.

To check the set-up, run `./check.sh`. It starts a second copy with a
throwaway token, tests it and removes it.

What the container gives you:

- The gateway does not run as root, has no shell and no Linux capabilities, and
  cannot write its own policies.
- Its port is published on this machine's loopback address only.
- An agent on the host that cannot use Docker can reach it only over HTTP, with
  its own token.

What you set up around it:

- **Run the agent as a user in neither the `docker` nor the `sudo` group.**
  Anyone who can use Docker on the host is root on it. An agent with that
  access can enter the container, read the volume and approve its own calls.
- **Keep `awsgw.yaml` and this folder owned by a user the agent cannot
  become.** The config file is on the host. An agent that can edit it can add
  itself a token or map an account to `dev`.
- **Supply the gateway's AWS credentials.** The Compose file sets none, and a
  call that reaches AWS returns `broker_error` until the gateway has them.

To approve or deny a waiting call:

```sh
docker compose exec gateway /usr/local/bin/agentgate approvals list --config /etc/awsgw/awsgw.yaml
docker compose exec gateway /usr/local/bin/agentgate approvals approve <id> --config /etc/awsgw/awsgw.yaml
```

The container has no health check. The image has no shell to run one with,
and a request without a token would write an audit event each time.

## Bearer tokens must not cross a network unencrypted

The listener speaks plain HTTP. If the agent is on another host, use an SSH
tunnel, a private network that encrypts, or a TLS proxy.

## Notes recorded per the spec's open decisions

- Not in the spec: over HTTP every approval is `out_of_band`, even where the
  policy allows `in_band`. The `DECISION` event keeps what the policy said, and
  `APPROVAL_PENDING` records the channel used.
- D6.1 -> (b), the default: plain HTTP, with the warning above.
- D6.3 -> the SDK ends a session when the client deletes it, when it has been
  idle for `session_idle_timeout`, or when the gateway stops. Each writes
  `SESSION_CLOSED`. A call that is waiting for an approval does not count as
  idle.
