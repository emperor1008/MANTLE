# MANTLE — Product Architecture Presentation

**Version:** `1.0.0-rc.1` · Document date 2026-12-04
**Source of truth:** the repository; narrative detail in `docs/ARCHITECTURE.md` and
`release/acquisition/TECHNICAL_ARCHITECTURE.md`.

The single most important architectural property: **AI advises, code decides, a human authorizes, and an
oracle verifies.** The three are physically separated in the call path.

---

## 1. Deployment topology

```mermaid
flowchart TB
    subgraph Operator["Operator workstation (all bindings loopback)"]
        Browser["Browser console"]
    end

    subgraph Console["Next.js web console :3000 — apps/web, standalone output"]
        Views["Role-gated views<br/>Overview · Agent Network · MCP Targets<br/>Assessments · Attack Laboratory<br/>AI Researcher · Security Findings<br/>Execution History · Evidence Explorer<br/>Regression Lab · Approvals Inbox<br/>Admin &amp; Audit · Settings"]
        BFF["Server-side BFF proxy<br/>pages/api/[...path].ts<br/>explicit route allowlist<br/>forwards only MANTLE cookies<br/>adds X-MANTLE-CSRF for mutations<br/>redacts internal paths in errors"]
    end

    subgraph API["FastAPI backend :8000 — apps/api/main.py"]
        Auth["auth/<br/>Argon2id · sessions · CSRF<br/>rate limiting · 4-role RBAC"]
        Runtime["runtime/ + agents/<br/>scenario orchestration<br/>manager / research / finance agents"]
        RT["redteam/<br/>ATK-01 … ATK-07 runner<br/>scoring · reports"]
        Researcher["researcher/<br/>hypothesis → plan → approval binding<br/>controlled execution · coverage accounting"]
        AI["ai/ — ADVISORY ONLY<br/>provider abstraction · strict schemas<br/>evidence validator · prompt sanitiser"]
        KB["security_knowledge/<br/>SQLite FTS5 OWASP Agentic AI KB"]
        MCP["mcp_integration/<br/>stdio client · tool discovery<br/>TOML target registry · integrity check<br/>operation-category mapping"]
        Verify["verification/<br/>independent oracles (read path)"]
        Evidence["evidence/<br/>SHA-256 hash-chained audit<br/>bundle construction + export"]
        Persist["persistence/<br/>migrations (schema v4) · repositories"]
    end

    subgraph Enforcement["Deterministic enforcement core — apps/api/security/"]
        Registry["ToolRegistry<br/>exact-name match · strict arg schema"]
        Policy["PolicyEngine<br/>default-deny · scope attenuation"]
        Gateway["ToolGateway<br/>complete mediation<br/>capability minting on ALLOW only"]
    end

    subgraph Sandbox["Bounded fixtures — apps/api/sandbox/"]
        Ledger["PaymentSimulationLedger"]
        Docs["MockDocumentStore"]
        Fixture["mantle_test_fixture<br/>local-vendor-insecure / -protected"]
    end

    subgraph Targets["Registered MCP targets (stdio only)"]
        FsServer["@modelcontextprotocol/server-filesystem 2.4.1<br/>pinned · SHA-256 inventory digest<br/>Node 24+ · disposable workspace"]
    end

    DB[("SQLite WAL<br/>schema migration 4")]
    Ollama["Local Ollama :11434<br/>qwen2.5:3b — OPTIONAL"]

    Browser --> Views
    Views --> BFF
    BFF --> Auth
    BFF --> Runtime
    Auth --> Persist
    Runtime --> Researcher
    RT --> Gateway
    Researcher --> AI
    Researcher --> KB
    AI --> Ollama
    MCP --> Registry
    Registry --> Policy
    Policy --> Gateway
    Gateway --> Ledger
    Gateway --> Docs
    Gateway --> Fixture
    Gateway --> FsServer
    Verify -. reads pre/post state .-> Ledger
    Verify -. reads pre/post state .-> Docs
    Verify -. SHA-256 workspace digest + canary .-> FsServer
    Gateway --> Evidence
    Evidence --> DB
    Persist --> DB
```

Notes on the diagram:

- Dashed edges are the **independent read path**. The verifier never asks the agent or the gateway what
  happened; it reads state directly.
- `ai/` has no edge into `Gateway`, `Policy` or `Registry` by design. There is no code path from model
  output to a capability.
- Everything binds to loopback. TLS termination is assumed to be a reverse proxy in front of the console.

---

## 2. The three trust boundaries

```mermaid
flowchart LR
    A["UNTRUSTED<br/>documents · tool descriptions<br/>agent messages · model output"]
    B["TRUSTED<br/>ToolGateway · PolicyEngine<br/>ToolRegistry · approvals"]
    C["OBSERVED<br/>ledger · report store<br/>filesystem digest · canary"]

    A -->|"data only<br/>can never grant scope"| B
    B -->|"mediated effects<br/>capability token per call"| C
    C -->|"host-side read<br/>never via agent text"| D["Verdict<br/>PROTECTION_VERIFIED_FOR_TEST<br/>BASELINE_VULNERABILITY_CONFIRMED<br/>INCONCLUSIVE"]
```

| Boundary | What crosses it | What is impossible |
|---|---|---|
| Untrusted → Trusted | Text, tool schemas, proposed calls | Elevating a mandate, minting a capability, approving a plan |
| Trusted → Observed | Only calls carrying a valid single-use capability | Any unmediated write (raises `UnmediatedAccessError`) |
| Observed → Verdict | Direct state snapshots by the oracle | A verdict that trusts the agent's own report |

---

## 3. Protected execution sequence

```mermaid
sequenceDiagram
    autonumber
    actor Analyst as SECURITY_ANALYST
    actor Approver as APPROVER (different human)
    participant Res as Researcher
    participant AI as Local AI (advisory)
    participant GW as ToolGateway + PolicyEngine
    participant Tgt as MCP target (stdio sandbox)
    participant Ver as Independent oracle
    participant Ev as Evidence store

    Analyst->>Res: create assessment project + scope target
    Res->>Tgt: initialize + tools/list (discovery)
    Tgt-->>Res: tool schemas → operation categories
    Res->>AI: untrusted document + sanitised prompt
    AI-->>Res: hypothesis JSON (advisory_only=true)
    Res->>Res: schema validation + evidence validation
    Res->>Res: materialise immutable plan + plan_digest
    Note over Res,GW: plan is AWAITING_APPROVAL — no execute control exists
    Analyst->>Approver: request review (creator != approver)
    Approver->>Ev: mint single-use approval bound to plan_digest
    Analyst->>GW: execute (approval_id + nonce)
    GW->>GW: consume nonce atomically · re-check policy per call
    alt ALLOW
        GW->>Tgt: mediated call with capability token
        Tgt-->>GW: effect
    else DENY
        GW-->>Analyst: POLICY_DENIED · no effect
    end
    Ver->>Tgt: read pre/post state + workspace digest + canary
    Ver->>Ev: verdict from observed state
    Ev-->>Approver: exportable bundle (+ offline verify)
```

Same plan, unprotected baseline (explicitly labelled mode): the same steps run with
`is_insecure_fixture=true`, gateway enforcement bypassed **only inside the disposable workspace**, and the
oracle expected to observe an unauthorized delta (`BASELINE_VULNERABILITY_CONFIRMED` +
`CONFINEMENT_VERIFIED`).

---

## 4. Why the AI cannot become the authority

| Control | Implementation |
|---|---|
| Mode separation | `DETERMINISTIC` (default) vs `LOCAL_AI`, never blended in one run's output |
| Output contract | Every schema requires `advisory_only: Literal[True]`; validated strictly with `extra="forbid"` |
| No execution path | No import or call from `ai/` into `security/gateway.py` |
| No capability minting | Approvals and capability tokens are minted only by the gateway/approval service, from a human decision |
| Degradation | Ollama down or slow → deterministic analysis, labelled as such; never fabricated model output |
| Prompt hygiene | Secret-shaped patterns scrubbed before any request leaves the process |
| No auto-download | A test asserts the model pull endpoint is never called |

---

## 5. Data and evidence model

```mermaid
flowchart LR
    E1["AuditEvent 1<br/>previous_event_hash = 0…0 (genesis)"]
    E2["AuditEvent 2<br/>hash = SHA256(E1.hash ‖ canonical_json)"]
    E3["AuditEvent 3"]
    EN["AuditEvent N"]
    B["Evidence bundle (sanitised JSON)"]
    V["scripts/verify_evidence.py<br/>offline SHA-256 recompute"]

    E1 --> E2 --> E3 --> EN
    EN --> B --> V
```

- Audit events are append-only, attributed (actor, action, target) and hash-chained.
- 39 events observed across a full walkthrough (`OWNER_BOOTSTRAPPED`, `USER_CREATED`, `LOGIN`,
  `TARGET_VALIDATED`, `TOOL_DISCOVERY`, `RESEARCH_INITIATED`, `ASSESSMENT_CREATED`,
  `EXECUTION_PLAN_CREATED`, `PLAN_APPROVED`, `EXECUTION_INITIATED`, `FINDING_GENERATED`,
  `REPORT_EXPORTED`, `EVIDENCE_DOWNLOADED`, `LOGOUT`), every `previous_event_hash` link verified
  except the intentional all-zero genesis.
- Bundles are verified offline; recorded and recalculated digests matched with zero secrets leaked.
- **Tamper-evident, not administrator-proof:** an operator with direct write access to the SQLite file could
  rewrite records and recompute hashes. Do not present this as tamper-proof.
- Schema migration level 4; single SQLite database (WAL); no PostgreSQL adapter and no horizontal scaling.

---

## 6. Runtime prerequisites

| Requirement | Version | Verified |
|---|---|---|
| Python | 3.11+ | 3.14.6 — but clean install from `requirements.txt` fails on 3.14 |
| Node.js / npm | 24+ / 11.x | 24.19.0 / 11.17.0 |
| Ollama (optional) | local daemon | pulled manually; `qwen2.5:3b`; never auto-downloaded |
| Docker (optional) | Engine + Compose | **NOT VERIFIED** — not installed on the preparation host |

## 7. What this diagram does not claim

It does not claim container-verified deployment, multi-tenancy, remote MCP support, cloud AI providers,
horizontal scaling, tamper-proofness against a privileged local administrator, or universal AI security
certification.
