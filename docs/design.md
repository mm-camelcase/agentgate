# AI Cloud Governance Gateway — Technical Design

**Status:** Draft v0.1 · **Audience:** Platform engineers, security architects, compliance reviewers

---

## 1. Overview

AI agents are increasingly being used to diagnose, operate, and modify cloud infrastructure. Today, the dominant integration pattern is to hand the agent the same credentials a human engineer would use — an SSO session, a service principal, a long-lived access key. This grants the agent the full blast radius of that identity, makes its actions indistinguishable from the human's in audit logs, and offers no mechanism to interpose review before a destructive change.

The **AI Cloud Governance Gateway** inverts this pattern. It is a control plane that sits between AI agents and cloud infrastructure. Agents never hold cloud credentials. Instead, they authenticate to the gateway and request the invocation of *tools* — well-defined, catalogued operations such as "describe instances in account X" or "restart service Y". The gateway evaluates every request against policy, obtains human approval where required, executes the operation using short-lived credentials it brokers itself, and records an attributable, tamper-evident audit trail.

The design is cloud-agnostic (AWS and Azure initially, extensible to others), model-agnostic (any AI platform that can speak the gateway's tool-invocation API), and orchestration-agnostic (usable from coding assistants, autonomous agents, or CI pipelines).

### 1.1 Goals

The platform must authenticate both agents and the humans they act for; constrain which tools any agent may invoke; enforce fine-grained, independently testable policies; broker short-lived, scoped cloud credentials; separate read-only from privileged operations; require human approval for configurable action classes; record complete audit trails suitable as compliance evidence; and support multiple organisations on shared infrastructure.

### 1.2 Non-goals

The gateway does not orchestrate agents, host models, or reason about prompt content. It treats the agent as an untrusted client and governs only the boundary between the agent and the cloud. It is also not a general-purpose secrets manager or a replacement for cloud-native IAM — it composes with those systems rather than supplanting them.

### 1.3 Threat stance

The design assumes prompts may be malicious (prompt injection is an unsolved problem), agents may behave unexpectedly or adversarially, and any credential exposed to a model context should be presumed leaked. Consequently: the agent is outside the trust boundary; safety derives from what the gateway *permits*, never from what the agent *intends*.

---

## 2. Design Principles

**Cloud-agnostic core, provider-specific edges.** All governance logic — identity, policy, approval, audit — operates on a neutral resource and action model. Provider knowledge is confined to pluggable adapters at the execution edge.

**Capability-based, not credential-based.** Agents request capabilities ("run tool T against resource R"), never credentials. Where credentials must exist, they are minted per-session, scoped to the approved operation, and never returned to the agent.

**Deny by default.** No tool is invocable, no resource reachable, and no credential mintable unless an explicit policy allows it. Absence of policy is a denial.

**Policy as data, independently testable.** Policies are declarative documents evaluated by a deterministic engine. They can be unit-tested, dry-run against historical traffic, and version-controlled independently of platform code.

**Every action attributable.** Each cloud API call is traceable to a tuple of (organisation, human principal, agent identity, session, tool invocation, policy decision). Cloud-side session names and tags carry the gateway correlation ID so cloud-native logs (e.g. CloudTrail, Azure Activity Log) can be joined to gateway audit records.

**Human-in-the-loop where it matters, frictionless where it doesn't.** Read-only diagnostics should feel instant; destructive or sensitive operations should pause for review without breaking the agent's workflow.

**Observable and evidenceable.** The system emits structured logs, metrics, and traces for its own operation, and produces immutable evidence artefacts mapped to compliance frameworks (ISO 27001, SOC 2) for the operations it governs.

---

## 3. High-Level Architecture

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted zone"]
        A[AI Agent / Assistant]
        U[Human user console]
    end

    subgraph Gateway["Governance Gateway (trusted control plane)"]
        GW[Agent Gateway API]
        ID[Identity & Session Service]
        TC[Tool Catalogue]
        PE[Policy Engine]
        AP[Approval Service]
        EX[Execution Service]
        CB[Credential Broker]
        AU[Audit Service]
        AD[Admin & Reporting API]
    end

    subgraph Providers["Cloud provider zone"]
        AWS[AWS Adapter]
        AZ[Azure Adapter]
        N[Future adapters]
    end

    A -->|tool requests| GW
    U -->|approvals, admin| AD
    GW --> ID
    GW --> TC
    GW --> PE
    PE --> AP
    GW --> EX
    EX --> CB
    EX --> AWS
    EX --> AZ
    EX --> N
    GW --> AU
    PE --> AU
    AP --> AU
    EX --> AU
    CB --> AU
```

The architecture divides into three zones. The **untrusted zone** contains agents and the user-facing console; nothing here is trusted with credentials or policy authority. The **trusted control plane** contains all governance services and is the only holder of cloud trust relationships. The **provider zone** is reached exclusively through adapters invoked by the Execution Service.

A single logical entry point — the **Agent Gateway API** — receives all agent traffic. This is deliberate: one choke point makes "every AI interaction flows through governance" an architectural property rather than a convention. The gateway exposes the tool catalogue to agents using a standard tool-calling interface (e.g. an MCP-compatible surface), so any agent framework that understands tool invocation can integrate without custom work.

### 3.1 Component responsibilities

| Component | Responsibility |
|---|---|
| Agent Gateway API | Terminates agent connections, authenticates sessions, validates requests against schemas, orchestrates the evaluate → approve → execute pipeline. |
| Identity & Session Service | Manages agent identities, user identities, delegation between them, and session lifecycle. Integrates with external IdPs. |
| Tool Catalogue | The registry of invocable operations: schemas, risk classes, provider bindings, version history. |
| Policy Engine | Deterministic evaluation of requests against declarative policy. Returns allow / deny / require-approval with obligations. |
| Approval Service | Manages approval requests, routing, notification, timeouts, escalation, and decision records. |
| Execution Service | Executes approved tool invocations via provider adapters, enforcing runtime constraints (timeouts, output limits, response filtering). |
| Credential Broker | Mints short-lived, scoped cloud credentials per invocation or session; never releases them outside the Execution Service. |
| Audit Service | Append-only, tamper-evident record of every request, decision, approval, execution, and credential issuance. |
| Admin & Reporting API | Tenant administration, policy management, catalogue management, dashboards, evidence export. |
| Provider Adapters | Translate neutral tool definitions into provider API calls; hold provider-specific credential logic. |

---

## 4. Identity Model

The identity model is the foundation of attribution. Three distinct identity types exist, and the separation between them is deliberate and load-bearing.

### 4.1 User identity

A **user** is a human principal within an organisation. Users authenticate via the organisation's external identity provider (OIDC / SAML), so the gateway inherits enterprise MFA, lifecycle, and group membership. Users hold roles within the gateway (operator, approver, policy author, tenant admin, platform admin) that are distinct from any cloud permissions. A user never receives cloud credentials from the gateway; users interact through the console for approvals, administration, and review.

### 4.2 Agent identity

An **agent** is a registered non-human principal: a specific AI assistant deployment, an autonomous agent, or a pipeline integration. Each agent has its own credential (workload identity, mTLS client certificate, or signed token — the mechanism is pluggable), its own risk profile, and its own tool entitlements. Agents are first-class, auditable principals — never anonymous, and never impersonating a user.

Critically, an agent acts **on behalf of** a user or a service context. Every agent session records this delegation: *agent A, operated by user U, in organisation O*. Autonomous or scheduled agents act on behalf of a registered service context with a named human owner, so accountability never evaporates. Policy can constrain both sides of the delegation — what the agent is allowed to do, intersected with what the delegating user is allowed to authorise.

### 4.3 Cloud identity

**Cloud identities** are the provider-side principals the gateway itself uses: an AWS IAM role it can assume, an Azure managed identity or service principal it can act as. These are configured per tenant, per provider, per environment, and are held exclusively by the Credential Broker. They are the *only* place where real cloud trust exists, which means the security review surface for "what could the AI possibly do to our cloud" collapses to the definitions of these identities plus gateway policy.

The mapping is many-to-many but always explicit: a tool invocation resolves, through policy, to exactly one cloud identity and one scoped credential derivation from it.

### 4.4 Session model

A **session** binds the three identities together for a bounded interaction:

```
Session {
  session_id          // correlation ID propagated everywhere, including into cloud audit logs
  organisation_id
  agent_id, agent_attestation
  user_id (or service_context_id with named owner)
  scopes_requested, scopes_granted
  created_at, expires_at, revoked_at?
  risk_context        // source network, agent platform, prior denials in session
}
```

Sessions are short-lived (configurable, minutes-to-hours), renewable subject to re-evaluation, and revocable instantly by any approver or admin. Revocation is honoured at the gateway (no new invocations) and at the broker (no new credentials); in-flight executions are cancelled where the provider permits. Session risk context accumulates: repeated denials or anomalous patterns within a session can trigger step-up requirements or automatic revocation.

---

## 5. Tool Catalogue

The catalogue is the vocabulary of everything an agent can ever do. If an operation is not in the catalogue, it does not exist as far as agents are concerned — there is no "raw API" escape hatch.

### 5.1 Tool definition

Each tool is a versioned, declarative document:

```yaml
tool: cloud.compute.describe_instances
version: 3
title: List and describe compute instances
risk_class: read_only            # read_only | mutating | privileged | destructive
input_schema:                    # JSON Schema; strictly validated
  account: {type: string, pattern: "^[0-9]{12}$"}
  region:  {type: string}
  filters: {type: object}
output_policy:
  max_bytes: 262144
  redact: [user_data, key_material, tags.secret_*]
bindings:
  aws:   {adapter: aws, operation: ec2.DescribeInstances, permissions: [ec2:DescribeInstances]}
  azure: {adapter: azure, operation: compute.virtualMachines.list, permissions: [Microsoft.Compute/virtualMachines/read]}
constraints:
  timeout_seconds: 30
  rate_limit: {per_session: 60/min}
```

Several properties of this design carry weight. The **risk class** is intrinsic to the tool, not left to policy authors to remember — a destructive tool is destructive everywhere, and policy can only add restrictions, never downgrade the class. The **input schema** is enforced by the gateway before policy evaluation, closing injection paths through malformed arguments. **Bindings** declare the exact provider permissions the tool needs, which lets the Credential Broker derive least-privilege credentials mechanically and lets reviewers see precisely what a tool can touch. The **output policy** governs what flows back into the model context: size limits and redaction rules keep secrets and oversized payloads out of prompts.

### 5.2 Curation and lifecycle

Tools are proposed, reviewed, and published through a controlled workflow (in practice: pull requests against a catalogue repository, with mandatory review for anything above read-only). Versions are immutable once published; deprecation is a policy event with a sunset window. Tenants may enable a subset of the global catalogue and may register private tools, subject to the same review discipline within their tenancy.

### 5.3 Composition and diagnosis packs

Because real diagnostic work involves sequences of calls, the catalogue supports **tool groups** (e.g. `diagnostics.networking`) that policy can grant as a unit, and **guided workflows** — curated multi-step tools whose internal steps are individually audited. This keeps the common case ergonomic without widening any single tool's authority.

---

## 6. Policy Engine

### 6.1 Model

Policy is declarative data evaluated by a deterministic engine. A policy rule matches on the full request context and yields an effect:

```
Decision = f(subject, delegation, tool, resource, environment, session, risk)
Effects: DENY | ALLOW | ALLOW_WITH_OBLIGATIONS | REQUIRE_APPROVAL
```

The context available to every rule includes: the agent identity and its attestation; the delegating user and their groups; the tool and its risk class; the target account/subscription, region, and resource selectors; environment tags (prod / staging / dev); time of day; session risk context; and tenant-wide settings such as freeze windows.

**Obligations** are conditions attached to an allow: "issue credentials valid for 5 minutes", "restrict to region eu-west-1", "notify #ops-channel", "record justification string from the agent". The Execution Service and Credential Broker enforce obligations; an obligation that cannot be honoured converts the decision to a denial.

### 6.2 Evaluation semantics

Evaluation is layered, and the combining rule is fixed: **explicit deny anywhere wins; approval requirements accumulate; otherwise the request must find an explicit allow at every applicable layer.**

1. **Platform guardrails** — non-overridable rules shipped with the platform (e.g. agents can never invoke credential-management tools against the gateway's own accounts).
2. **Tenant policy** — the organisation's rules: which tools are enabled, which environments are reachable, approval thresholds, freeze windows.
3. **Team / project policy** — narrower grants within the tenant.
4. **Session grants** — what this specific session was scoped to at creation.

Because evaluation is deterministic and side-effect-free, every decision is reproducible: the audit record stores the policy bundle version and full input context, so any historical decision can be re-derived exactly during an investigation.

### 6.3 Testability

Policies ship with their own test suites: assertions of the form "given this request context, expect this decision". The engine exposes a **dry-run mode** (evaluate and record, do not enforce) for staging new policy, and a **replay mode** that runs a proposed policy bundle against recorded historical traffic and reports the decision diff. Policy changes to production tenants go through the same approval workflow the platform provides for cloud changes — the gateway governs itself.

### 6.4 Separating read from write

The risk-class system makes the read/write separation structural. A typical tenant baseline: `read_only` tools auto-allowed in non-production and allowed with notification in production; `mutating` tools require approval in production; `privileged` and `destructive` tools require approval everywhere, with two-person review in production. Because the class is bound to the tool definition, no policy misconfiguration can silently make a destructive tool auto-approved — the platform guardrail layer forbids it.

---

## 7. Request Lifecycle and Data Flow

The end-to-end path of a single tool invocation:

```mermaid
sequenceDiagram
    participant Agent
    participant GW as Gateway API
    participant PE as Policy Engine
    participant AP as Approval Service
    participant EX as Execution Service
    participant CB as Credential Broker
    participant CP as Cloud Provider
    participant AU as Audit Service

    Agent->>GW: invoke(tool, args) [session token]
    GW->>GW: authenticate session, validate args against schema
    GW->>AU: record REQUEST
    GW->>PE: evaluate(context)
    PE->>AU: record DECISION (+ policy bundle version)
    alt DENY
        GW-->>Agent: denied (reason class only)
    else REQUIRE_APPROVAL
        PE->>AP: open approval request
        AP->>AU: record APPROVAL_PENDING
        AP-->>GW: pending (invocation parked)
        Note over Agent,AP: Human approver reviews full context in console
        AP->>AU: record APPROVAL_DECISION (who, when, justification)
    end
    GW->>EX: execute(invocation, obligations)
    EX->>CB: request credential (tool bindings ∩ policy scope)
    CB->>AU: record CREDENTIAL_ISSUED (scope, TTL)
    CB-->>EX: short-lived scoped credential
    EX->>CP: provider API call (session name = correlation ID)
    CP-->>EX: response
    EX->>EX: apply output policy (redaction, size limits)
    EX->>AU: record EXECUTION (request, response digest, timing)
    EX-->>GW: filtered result
    GW-->>Agent: result
```

Points worth noting in this flow. Denials return only a **reason class** (e.g. "not permitted by tenant policy"), never the policy internals — an adversarial agent should not be able to map the policy surface through probing; the full reasoning is visible to humans in the console. Approval **parks** the invocation with its exact arguments frozen; what the approver sees is byte-for-byte what will execute, eliminating approve-then-swap races. Credentials are requested *after* approval, scoped to the intersection of the tool's declared permissions and the policy decision's resource scope, and consumed inside the Execution Service — the agent never sees them at any point in the flow. Output filtering happens *before* anything re-enters the model context.

### 7.1 Asynchronous continuation

Approvals may take minutes or days. The gateway therefore treats invocations as durable jobs: the agent receives a `pending` handle immediately, can poll or subscribe for resolution, and well-behaved agent frameworks can suspend and resume their plan. Expired approvals (configurable TTL) resolve to denial and are audited as such.

---

## 8. Credential Broker

The broker is the most security-critical component, and its contract is narrow by design.

**Inputs:** an approved invocation, the tool's provider bindings, and the policy decision's scope obligations. **Output:** a credential handle usable only by the Execution Service, never serialised into any response, log, or model-visible artefact.

For AWS, the broker assumes a tenant-configured IAM role and applies a dynamically generated session policy that narrows the credential to exactly the declared permissions, target account, region and resource ARNs, with a TTL matched to the tool's timeout (minutes, not hours). The session name embeds the gateway correlation ID so CloudTrail entries join cleanly to gateway audit records. For Azure, the broker acquires tokens for a tenant-configured service principal or managed identity, scoped by resource-group- or resource-level RBAC assignments that the tenant provisions per risk tier, again with minimal lifetime and correlation metadata. Other providers implement the same interface: *given (bindings, scope, TTL, correlation ID), return the narrowest credential the provider supports.*

The broker's own provider credentials — the roles it can assume, the principals it can act as — are the platform's crown jewels. They live in an HSM-backed or cloud-KMS-backed secret store, are rotated automatically, are usable only from the broker's runtime identity, and every issuance is audited with full scope details. The broker enforces platform guardrails independently of the policy engine (defence in depth): it will refuse to mint credentials exceeding a tool's declared bindings even if handed a malformed decision.

A deliberate consequence of this design: **there is no code path by which a credential can reach an agent.** The API surface simply has no field for it.

---

## 9. Approval Workflow

Approvals convert risk into reviewable moments without turning the platform into a ticketing system.

An approval request captures the frozen invocation (tool, arguments, target resources), the full identity chain (org / user / agent / session), the policy decision that demanded review, a diff-style preview of intended effect where the adapter can compute one (e.g. "this will modify 3 security group rules"), and the agent-supplied justification string if policy obliged one.

**Routing** is policy-driven: by tool risk class, environment, resource tags, or cost estimate. Rules can require a single approver from a named group, two-person review, or exclude the delegating user from approving their own agent's actions (separation of duties). **Notification** is pluggable — console, email, chat integrations — but the decision itself is only ever recorded through the authenticated console or API, with optional step-up authentication for destructive classes. **Timeouts and escalation** are configurable per rule; the safe default on expiry is denial.

Approvals can be granted per-invocation or, where policy allows, as a **bounded standing approval**: "this session may restart this specific service up to 3 times in the next hour". Standing approvals are themselves audited objects with explicit scope and expiry, so convenience never becomes an invisible blanket grant.

Every decision records who approved, when, from where, what they saw (a content hash of the presented context), and their stated reason — sufficient for a compliance reviewer to reconstruct the judgement, not merely the outcome.

---

## 10. Audit and Evidence

### 10.1 Audit pipeline

Every material event — session creation, request, policy decision, approval lifecycle, credential issuance, execution, output filtering, admin change, policy change — is written as a structured event to an **append-only, hash-chained log** (each event carries the digest of its predecessor; periodic checkpoints are anchored to external write-once storage). Tampering is therefore detectable, and retention is enforced by storage-level immutability (e.g. object-lock semantics) per tenant policy.

Events share a common envelope:

```
AuditEvent {
  event_id, event_type, occurred_at
  organisation_id, session_id, correlation_id
  actor {kind: user|agent|system, id}
  subject {tool?, resource?, policy?, approval?}
  payload_digest, prev_event_digest
  payload            // full context, redacted per classification rules
}
```

The correlation ID is the join key across the whole estate: gateway events, provider-side logs (CloudTrail, Azure Activity Log), and the agent platform's own transcript can all be aligned on it. This is what makes the attribution guarantee real rather than aspirational — a suspicious cloud API call can be traced back through the gateway to the exact tool invocation, policy decision, approving human, delegating user, and agent session that produced it.

### 10.2 Reporting and compliance evidence

The Reporting service builds on the audit stream to provide operational dashboards (invocation volumes, denial rates, approval latency, per-agent risk profiles), anomaly surfacing (novel tool usage, unusual target resources, denial bursts), and **evidence packs**: exportable, integrity-verifiable bundles mapped to control frameworks — e.g. demonstrating for ISO 27001 / SOC 2 purposes that privileged operations required documented approval, that credentials were short-lived and scoped, and that the audit chain is intact for the review period. SIEM integration is a first-class export path: the event stream is available in standard formats over standard transports so enterprises can fold gateway telemetry into existing detection pipelines.

---

## 11. Security Model and Trust Boundaries

```mermaid
flowchart TB
    subgraph TB1["Boundary 1: Agent ↔ Gateway (untrusted → trusted)"]
        direction LR
        a1[Agent] -->|authn, schema validation,<br/>rate limits, no credentials cross| g1[Gateway API]
    end
    subgraph TB2["Boundary 2: Control plane ↔ Credential Broker (trusted → highly trusted)"]
        direction LR
        g2[Control plane services] -->|narrow issuance API,<br/>independent guardrails| b1[Broker + secret store]
    end
    subgraph TB3["Boundary 3: Gateway ↔ Cloud providers"]
        direction LR
        e1[Execution Service] -->|scoped short-lived creds,<br/>egress-restricted| c1[Provider APIs]
    end
    subgraph TB4["Boundary 4: Tenant ↔ Tenant"]
        direction LR
        t1[Org A data/policy/identities] ---|logical isolation,<br/>per-tenant keys & cloud identities| t2[Org B]
    end
```

**Boundary 1 — agent to gateway.** Everything arriving here is untrusted input, including well-formed requests, because the prompt driving the agent may be attacker-controlled. Controls: strong agent authentication bound to a delegating human, strict schema validation, rate limiting, session risk accumulation, and an API surface that is *incapable* of expressing "give me credentials" or "run arbitrary API call".

**Boundary 2 — control plane to broker.** Even gateway services don't get raw secrets. The broker exposes only "issue scoped credential for approved invocation X" and validates the request against tool bindings itself. Compromise of a control-plane service therefore does not directly yield cloud credentials.

**Boundary 3 — gateway to cloud.** The Execution Service runs in an egress-restricted environment that can reach only provider API endpoints. Credentials it holds are minutes-lived and scoped to single invocations; their theft has a small, fast-closing window and a fully attributed trail.

**Boundary 4 — tenant to tenant.** Tenancy is enforced in three independent layers: every query and event is partitioned by organisation ID at the data layer; per-tenant encryption keys protect data at rest; and — most importantly — cloud identities are per-tenant, so even a logic flaw in data isolation cannot let tenant A's invocation execute with tenant B's cloud trust. Deployment can be shared control plane with isolated data planes, or fully dedicated per-tenant for regulated customers.

### 11.1 Threat model (summary)

| # | Threat | Vector | Primary mitigations |
|---|---|---|---|
| T1 | Prompt injection drives agent to destructive action | Malicious content in code, tickets, logs the agent reads | Deny-by-default catalogue; risk classes; approval gates on mutating/destructive tools; frozen-argument approvals; output filtering limits what re-enters context |
| T2 | Credential exfiltration to model context | Agent asks for or induces credential disclosure | Credentials structurally never cross Boundary 1; broker output confined to Execution Service; redaction rules strip secret-shaped material from tool outputs |
| T3 | Policy-surface mapping / probing | Agent iterates requests to learn what's allowed | Reason-class-only denials; rate limits; session risk scoring escalates on denial bursts; probing patterns surfaced to reporting |
| T4 | Approve-then-swap (TOCTOU) | Mutating arguments after human approval | Invocation frozen and content-hashed at approval time; execution verifies hash |
| T5 | Approver fatigue / rubber-stamping | High approval volume erodes scrutiny | Effect previews and diffs; bounded standing approvals reduce noise; two-person rules for destructive class; approval latency and override metrics reported |
| T6 | Insider misuse via agent delegation | User launders privileged action through an agent | Decisions intersect agent *and* user entitlements; separation of duties (no self-approval); full delegation chain in audit |
| T7 | Compromised control-plane service | Vulnerability in a gateway component | Broker guardrails independent of policy engine; egress restriction; per-service runtime identities; hash-chained audit detects tampering |
| T8 | Broker root credential theft | Theft of the platform's own cloud trust | HSM/KMS-backed storage; short-lived platform credentials with automatic rotation; issuance anomaly detection; per-tenant identities cap blast radius |
| T9 | Cross-tenant access | Data-layer bug or malicious tenant | Three-layer isolation (data partitioning, per-tenant keys, per-tenant cloud identities) |
| T10 | Malicious or flawed tool definition | Overbroad bindings smuggled into catalogue | Reviewed publication workflow; immutable versions; bindings visible at review; broker refuses issuance beyond declared bindings |
| T11 | Audit evasion or tampering | Deleting or altering evidence post-incident | Append-only hash chain, external anchoring, write-once retention, SIEM streaming (copies leave the platform in near-real-time) |
| T12 | Replay of captured requests | Reusing a valid signed invocation | Nonced, short-expiry request signatures bound to session; single-use invocation IDs |

---

## 12. API Boundaries

The platform exposes three deliberately separate API surfaces, because their trust levels, consumers, and change cadences differ.

**Agent API (untrusted consumers).** The narrowest surface: establish/renew/end session; discover the tools this session may see (the catalogue view is itself policy-filtered — agents don't learn about tools they can't use); invoke a tool; poll or subscribe for pending results. It speaks a standard tool-calling protocol so agent frameworks integrate natively. There are no administrative, policy, approval, or credential operations here — not restricted, *absent*.

**Console/Approver API (authenticated humans).** Approval queues and decisions, session visibility and revocation, personal audit views, justification workflows. Step-up authentication is enforceable per action class.

**Admin API (privileged humans and automation).** Tenant lifecycle, identity provider configuration, agent registration, catalogue management, policy bundle management (with dry-run and replay endpoints), reporting, evidence export, and platform configuration. All admin mutations flow through the same audit pipeline they administer.

Internally, components communicate over authenticated service-to-service channels with per-service identities; the broker's internal API is reachable only from the Execution Service's network segment.

---

## 13. Extensibility Strategy

Extensibility is achieved by holding four contracts stable and letting everything behind them vary.

**Provider adapters.** An adapter implements: translate a tool binding into provider calls; mint scoped credentials for the broker (`(bindings, scope, ttl, correlation) → credential`); compute effect previews where possible; and map provider errors into the neutral error model. Adding a provider (GCP, on-prem APIs, Kubernetes clusters, SaaS control planes) means implementing this interface plus contract tests — no governance-layer changes. Adapters are versioned and sandboxed: an adapter fault must not compromise the control plane.

**Agent platform integrations.** Because the Agent API is a standard tool-calling surface, new AI platforms integrate by speaking the protocol; per-platform attestation plugins let the identity service verify agent provenance where the platform supports it.

**Policy types.** The engine's context object is extensible: new signal providers (cost estimation, CMDB ownership lookup, vulnerability context, business-hours calendars) register as context enrichers, and policies can match on the enriched fields without engine changes.

**Approval mechanisms and identity providers.** Notification channels, decision transports (chat-based approve buttons that deep-link to the authenticated console), external ITSM synchronisation, and additional OIDC/SAML IdPs are all plugin points behind stable interfaces.

Tool definitions, policy bundles, and adapter contracts are all declarative and versioned, which is what makes the open-source model workable: contributions are reviewable data and narrowly-scoped code, not sprawling changes to the trusted core.

---

## 14. Deployment Considerations

**Topology.** The control plane is a set of stateless services (gateway, policy, approval, admin) over three stateful concerns: the relational system-of-record (tenants, identities, catalogue, policy, sessions), the append-only audit store, and the broker's secret store. Stateless services scale horizontally; the audit path is designed for high write throughput and is the component to size first.

**Placement.** Three supported models, in increasing isolation: multi-tenant SaaS (shared control plane, per-tenant keys and cloud identities); dedicated single-tenant deployment inside the customer's own cloud accounts; and hybrid, where the control plane is shared but Execution Service + Credential Broker run inside the customer boundary so provider credentials never leave it. The component separation exists partly to make this third model natural.

**Runtime security.** Each service runs with its own workload identity and least-privilege access to its own state. The Execution Service and broker run in an egress-allowlisted segment (provider API endpoints only). Platform secrets live in KMS/HSM-backed storage with automated rotation. The platform's own infrastructure should be reproducible from declarative IaC and governed by the same review discipline it enforces — including, once bootstrapped, using the gateway to govern changes to itself.

**Availability and failure posture.** The system fails closed: if the policy engine, broker, or audit write path is unavailable, invocations are rejected or parked — never executed ungoverned. Audit writes are synchronous in the invocation path (an action that cannot be recorded does not happen). Approval state is durable across restarts. Degraded modes (e.g. read-only tools continuing while approvals are impaired) are explicit, policy-controlled choices, not accidents.

**Observability.** Structured logs, metrics (decision latency, approval SLAs, credential issuance rates, denial ratios), and distributed traces keyed by the same correlation ID as the audit trail. The platform's operational telemetry is deliberately distinct from the governance audit stream: one is for running the system, the other is evidence.

---

## 15. Compliance Alignment

The design maps directly onto common control expectations: least privilege and need-to-know (scoped short-lived credentials, deny-by-default catalogue); segregation of duties (approver ≠ delegator, two-person destructive review); change management (approval workflow with frozen change content and recorded justification); logging and monitoring (tamper-evident audit, SIEM export); access review (per-tenant entitlement reports of which agents/users can invoke what, against what); and cryptographic key management (KMS/HSM custody of platform trust). Evidence packs are generated from the audit chain rather than assembled by hand, so audit preparation becomes an export, not a project.

---

## 16. Implementation Phasing (indicative)

A credible build order that keeps every milestone independently valuable:

1. **Walking skeleton** — single provider (AWS), read-only tool subset, sessions, deny-by-default policy, full audit path. Proves the attribution chain end-to-end.
2. **Approvals and mutation** — risk classes enforced, approval service, frozen-argument review, first mutating tools.
3. **Credential hardening** — dynamic session-policy scoping, correlation into CloudTrail, broker guardrails, egress restriction.
4. **Second provider (Azure)** — validates the adapter contract and the neutral resource model against a genuinely different IAM philosophy.
5. **Multi-tenancy and admin** — tenant isolation layers, IdP integration, admin API, policy dry-run/replay tooling.
6. **Reporting and evidence** — dashboards, anomaly surfacing, SIEM export, evidence packs.

Each phase ends with its threat-model rows re-verified against the running system.

---

## Appendix A — Glossary

**Tool** — a catalogued, schema-validated, risk-classified operation an agent may request. **Session** — a bounded, revocable binding of agent + user + organisation + scopes. **Obligation** — a condition attached to an allow decision, enforced at execution/issuance time. **Binding** — a tool's declared mapping to provider operations and the exact permissions they require. **Evidence pack** — an integrity-verifiable export of audit events mapped to a compliance framework for a review period. **Standing approval** — a bounded, expiring, audited pre-authorisation for repeated invocations within explicit limits.
