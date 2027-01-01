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
| M4 — Broker + real read-only execution | `M4-broker-execution.md` | ✅ implemented (real-AWS run recorded in README-M4.md) |
| M5 — Approvals + first mutating tools | `M5-approvals.md` | ✅ implemented (real-AWS run with in-chat approval recorded in README-M5.md) |
| M6 — MCP over HTTP + gateway container | `M6-compose-deploy.md` | ✅ implemented |
| M7–M12 — Phase 2 (identity, policy CM, approvals v2, catalogue depth, hardening, evidence) | not specced — see `docs/phase-2-build-plan.md` | 🔮 |
| Postgres store + AWS deploy (moved out of M6 on 1 January 2027) | not specced — starting text at the end of `M6-compose-deploy.md` | 🔮 |

Update this table when a milestone lands. "The current milestone" in
AGENTS.md means the first ⬜ row. When no row is ⬜, as now, no milestone is
in scope: Phase 1 (M1–M6) is complete, and the next piece of work starts
with its spec. 🔮 rows have no spec yet: before starting one, WRITE ITS SPEC
FIRST (see "Authoring a new spec" below), then mark its row ⬜ — never
implement straight from a build plan.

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

## Authoring a new spec (for M7+ and any phase beyond)

The full project arc lives in three layers: `docs/design.md` (the
architecture and threat model — the "why"), `docs/phase-<n>-build-plan.md`
(milestone sketches — the "what, roughly"), and `specs/M<n>-*.md` (binding
contracts — the "exactly what"). Specs M1–M6 are the house style; M3–M5 are
the best models to imitate. To turn a build-plan milestone into a spec:

1. **Sections, in order:** Goal (one paragraph, ends with the demo) · In
   scope (exhaustive: packages, types, config keys, CLI contracts, docs) ·
   Out of scope (name the tempting adjacent work explicitly) · Open
   decisions · Acceptance tests (numbered, concrete inputs => observable
   outputs) · Manual verification (`README-M<n>.md` contents) · Definition
   of done (`make check` + the demo).
2. **Schemas first.** Any new persistent entity or shared shape gets a
   `schemas/*.md` file in the same change (model: `schemas/approval.md`),
   and the spec defers to it. New audit event types, new `Store`/interface
   methods, and amendments to earlier milestones' work must be granted
   *explicitly* in the spec — implementers may not infer them.
3. **Open decisions carry defaults.** Format: `D<milestone>.<n>` — options,
   recommendation, and a default that never blocks a build. Genuinely
   owner-only choices (spend money, expose a port to the internet, relax a
   security rule) get a default of "don't, and document what's missing".
4. **Acceptance tests are the spec's teeth.** Every security rule the
   milestone touches gets a test (leakage greps, fail-closed paths,
   same-transaction properties). No sleeps; fake clocks/ticks; no real AWS
   or network — fakes behind narrow interfaces.
5. **Scope discipline.** One milestone per spec; if the build-plan paragraph
   is too big to spec crisply, split it into M<n>a/M<n>b rather than
   hand-waving. Anything from a later milestone that leaks in must be
   listed under Out of scope by name.
6. **Honour the invariants everywhere:** CLAUDE.md security rules 1–5,
   deny-by-default, injected Clock, ULIDs, no cgo, wrap errors, and the
   design doc's structural promises (no code path returns credentials to an
   agent; audit write failure = operation failure; risk class can only be
   restricted by policy, never downgraded).

Then add the milestone row to the table above, and update the row of the
build plan it came from if reality diverged (build plans are context and
may be corrected; specs and schemas may not be silently corrected).

## Environment note for remote/CI sessions

Go module downloads may fail through a restrictive egress proxy because
proxy.golang.org redirects zips to storage.googleapis.com and new deps need
sum.golang.org. If (and only if) those exact hosts are blocked while
proxy.golang.org itself is allowed, bypassing the local proxy for
`storage.googleapis.com,sum.golang.org` (append to NO_PROXY) is the known
fix — both are backends of the sanctioned Go module infrastructure.
