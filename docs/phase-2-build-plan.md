# AI Cloud Governance Gateway — Phase 2 Build Plan (sketch)

**Status:** roadmap sketch — context, not contract. Specs in `specs/` are the
contract; none of the milestones below is specced yet. When Phase 1 (M1–M6)
is done, spec these one at a time following `specs/README.md` §"Authoring a
new spec". Numbering continues from Phase 1: these are **M7–M12**.

**Theme:** Phase 1 produced a working single-user guardrail. Phase 2 makes it
trustworthy for a *team* on one tenant: real identities, testable policy
change management, approvals that scale past one person, and audit that
stands up as evidence. Still AWS-only, still one organisation.

**Explicit non-goals for Phase 2:** Azure/GCP (Phase 3), Vault backend
(Phase 3), multi-tenancy (Phase 4), web console (Phase 4 — the CLI remains
the console), SaaS anything.

---

## Milestones (each independently demoable)

**M7 — Real identity & delegation.**
Humans stop being a config string. `agentgate login` via OIDC device flow
against any standard IdP (Google/Okta/Entra); user records + short-lived CLI
session tokens in the store. Agent registration becomes first-class
(`agentgate agents register`, extending M6's token list into store-backed
agent identities with named owners). Every gateway session now records the
full delegation chain *agent A operated by user U* (design §4.2), and
PolicyInput.user becomes real. Approver identity on `approvals
approve/deny` is the logged-in user, which unlocks separation of duties:
policy can deny self-approval (approver == delegating user). *Demo: two
humans; the one who asked the agent to restart prod cannot approve it;
the other can — and the audit trail names both.*

**M8 — Policy change management (dry-run + replay).**
Policy stops being edit-and-pray. `agentgate policy dryrun` evaluates a
candidate bundle alongside the active one, recording would-be decisions as
DECISION_SHADOW events without enforcing them. `agentgate policy replay
--since` re-runs recorded REQUEST/DECISION history against a candidate
bundle and prints a decision diff (the audit log already stores full
PolicyInput context — M3 made decisions reproducible; this cashes that in).
Policy bundles get explicit versions (git SHA or content hash lineage in
POLICY_LOADED), and a context-enricher seam (design §13) so new PolicyInput
signal providers (business-hours calendar first, cost estimate later) can
register without engine changes. *Demo: propose a tighter baseline, replay
last week's traffic, see exactly which three historical calls would now
require approval, promote with confidence.*

**M9 — Approvals v2: standing approvals, two-person review, notifications.**
Bounded standing approvals per design §9: "this session may restart this
exact service up to 3 more times before 18:00", stored as audited objects
with scope digest, counter, and expiry — convenience without invisible
blanket grants. Two-person review for the destructive class in prod
(second approver must differ from the first; builds on M7 identity).
Pluggable notification dispatch on APPROVAL_PENDING (webhook first — that
covers Slack/Discord/Teams — email later); decisions still only enter via
authenticated CLI/API, never via the notification channel. Per-class
routing (which classes may use in-band elicitation) moves from hardcoded
obligation into policy data. *Demo: three restarts, one approval; then a
destructive change needing two different humans, pinged in Slack.*

**M10 — Catalogue depth: tool groups & guided workflows.**
Tool groups (`diagnostics.networking`) grantable as a unit by policy, and
guided workflows — curated multi-step tools whose steps are individually
audited under one parent correlation (design §5.3). Grow the catalogue to
~30 tools across ec2/ecs/s3/logs/cloudwatch/route53/rds read paths plus a
handful of tightly-scoped mutations. This milestone is mostly YAML + schema
+ a workflow executor; it should NOT touch policy or broker internals.
*Demo: "why is checkout slow?" runs a networking diagnosis pack — six calls,
one approval surface, every step in the audit chain.*

**M11 — Hardening & detection.**
Session risk gets teeth: denial bursts or novel-tool patterns raise
session.risk, policy can require step-up (fresh `agentgate login`) or
auto-revoke (design §4.4). Audit chain checkpoints anchored to external
write-once storage (S3 object lock) on an interval, closing threat T11's
"delete the whole database" gap. Broker/root-credential rotation runbook +
`agentgate doctor` verifying trust-policy hygiene. Deployment profile for
egress-restricted execution (allowlist provider endpoints only). *Demo:
a prompt-injected agent probing tool-by-tool gets its session revoked
mid-stream, and the tampered-with local audit DB is caught by the anchored
checkpoint.*

**M12 — Reporting & evidence packs.**
`agentgate report` — invocation volumes, denial rates, approval latency,
per-agent profiles, over any window. SIEM export: audit stream as JSON
Lines over HTTP push or file tail, documented field mapping. Evidence
packs (design §10.2): integrity-verifiable bundle for a review period
proving privileged ops had documented approval, credentials were
short-lived/scoped, chain intact — mapped to the ISO 27001 / SOC 2
controls listed in design §15. *Demo: an auditor asks "prove production
changes were reviewed in Q3"; the answer is one command and a verifier.*

---

## Carried over from Phase 1: Postgres store + AWS deploy

Unnumbered, and not tied to a place in the M7–M12 order: schedule it when a
deployment needs it. Postgres behind the existing `Store` interface, a
Compose stack with gateway + postgres, and Terraform for one small EC2
instance running it. It left M6 on 1 January 2027, when M6 closed at the
HTTP transport and the gateway container. The starting text for its spec,
with the two parity acceptance tests, is at the end of
`specs/M6-compose-deploy.md`. *Demo: the same Claude Code config pointed at
the remote URL, with the audit chain in Postgres.*

---

## Phase 3 / Phase 4 (direction only — do not spec yet)

- **Phase 3 — provider breadth:** Azure adapter as the second provider
  (validates the neutral binding/credential model against a genuinely
  different IAM philosophy — design §16.4); optional Vault backend behind
  the Broker interface (the Phase 1 plan promised this here); GCP if the
  adapter contract survived Azure unchanged.
- **Phase 4 — multi-org & console:** tenant isolation layers (data
  partitioning, per-tenant keys, per-tenant cloud identities — design §11
  boundary 4), admin API, React console for approvals/audit/policy, SSO for
  the console, SaaS/hybrid deployment models (design §14).

When a phase graduates from sketch to build, write its own
`docs/phase-<n>-build-plan.md` refinement first, then spec milestone by
milestone.
