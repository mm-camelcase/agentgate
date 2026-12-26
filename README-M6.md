# M6: MCP over HTTP

> Status: the HTTP transport and the token per agent are built and tested
> against faked AWS. Postgres, the Dockerfile, Docker Compose and Terraform
> from the M6 spec are not built. No run against a real AWS account is
> recorded.

## What this mode is for

With `serve --stdio` the agent starts the gateway, so the gateway inherits the
agent's user and environment. With `serve --http` the gateway is already
running and the agent connects with a token. The gateway can then run as a
different user or on a different host, with AWS credentials the agent never
has.

Two things to know before you rely on it:

- **Run the gateway as a user the agent cannot become.** Keep the config, the
  policies, the tool catalogue, the data directory and the AWS credentials
  readable by that user only. An agent whose user can use `sudo` or Docker can
  become any user on that host. The gateway does not check any of this.
- **An agent can still approve its own mutating calls.** The approval prompt
  goes to the agent's MCP client, and an agent that speaks MCP itself can
  answer it. See limit 1 in `docs/limitations.md`.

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
      "headers": { "Authorization": "Bearer ${AGENTGATE_TOKEN}" }
    }
  }
}
```

## Bearer tokens must not cross a network unencrypted

The listener speaks plain HTTP. If the agent is on another host, use an SSH
tunnel, a private network that encrypts, or a TLS proxy.

## Notes recorded per the spec's open decisions

- D6.1 -> (b), the default: plain HTTP, with the warning above.
- D6.3 -> the SDK ends a session when the client deletes it, when it has been
  idle for `session_idle_timeout`, or when the gateway stops. Each writes
  `SESSION_CLOSED`. A call that is waiting for an approval does not count as
  idle.
