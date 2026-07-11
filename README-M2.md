# M2 manual verification

Create `awsgw.yaml` from the example:

```sh
cp example.awsgw.yaml awsgw.yaml
```

Configure Claude Code with this MCP server:

```json
{
  "mcpServers": {
    "awsgw": {
      "command": "go",
      "args": ["run", "./cmd/agentgate", "serve", "--stdio"]
    }
  }
}
```

Expected stub transcript:

```text
User: list my S3 buckets
Claude: calls s3.list_buckets
awsgw: {"stub":true,"tool":"s3.list_buckets","echo_digest":"..."}

User: restart service api in prod
Claude: calls ecs.restart_service
awsgw: not_permitted
```

Then inspect the audit log:

```sh
go run ./cmd/agentgate audit list
go run ./cmd/agentgate audit verify
```

Expected result: requests, decisions, stub execution events, session events,
and `chain OK`.
