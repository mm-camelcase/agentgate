# Milestone specs — how to use this directory

Each `M<n>-*.md` is the complete, binding contract for one milestone.
`docs/design.md` and `docs/phase-1-build-plan.md` are context; when they
disagree with a spec, **the spec wins**. When a spec disagrees with a file
in `schemas/`, **the schema wins** — stop and reconcile before coding.

## Status

| Milestone | Spec | State |
|---|---|---|
| M1 — Skeleton + audit spine | `M1-skeleton-audit.md` | ✅ implemented |
| M2 — MCP server + catalogue (stubbed) | `M2-mcp-catalog.md` | ✅ implemented |
| M3 — Policy engine (embedded OPA) | `M3-policy-engine.md` | ✅ implemented |
| M4 — Broker + real read-only execution | `M4-broker-execution.md` | ⬜ next |
| M5 — Approvals + first mutating tools | `M5-approvals.md` | ⬜ |
| M6 — Compose mode + AWS deploy | `M6-compose-deploy.md` | ⬜ |

Update this table when a milestone lands. "The current milestone" in
CLAUDE.md means the first ⬜ row.

## Rules for implementing a milestone (recap + specifics)

1. Work only the current spec; "later milestone" items are out of scope
   even when trivial.
2. Acceptance tests go in `internal/accept/m<n>_test.go` and must match the
   spec's numbered list. Reuse the shared harness helpers from earlier
   suites (`newStore`, `repoRoot`, `callText`, `eventsForTool`, …) instead
   of duplicating them.
3. A spec may explicitly amend earlier work (e.g. M3 deleted the M2 stub and
   said how M2's tests survive). If you need an amendment the spec doesn't
   grant, that's a spec bug: stop and ask, or record it as a new OPEN
   DECISION rather than silently diverging.
4. Never sleep in tests; everything time-driven takes the injected Clock
   (and, from M5, an injectable tick channel).
5. Before using any MCP go-sdk capability (elicitation, streamable HTTP,
   progress), read the SDK source in the module cache and match its real
   API. The specs describe intent; the SDK defines the shape.
6. Security rules 1–5 in CLAUDE.md override everything here.

## OPEN DECISION blocks

M4–M6 contain `D<milestone>.<n>` decision points: options, a
recommendation, and a **default**. If the project owner hasn't said
otherwise by the time you get there, take the default, note it in the
milestone README (`README-M<n>.md`), and move on — decisions never block a
build. If you must deviate from both the recommendation and the default,
write down why in the milestone README.

## Environment note for remote/CI sessions

Go module downloads may fail through a restrictive egress proxy because
proxy.golang.org redirects zips to storage.googleapis.com and new deps need
sum.golang.org. If (and only if) those exact hosts are blocked while
proxy.golang.org itself is allowed, bypassing the local proxy for
`storage.googleapis.com,sum.golang.org` (append to NO_PROXY) is the known
fix — both are backends of the sanctioned Go module infrastructure.
