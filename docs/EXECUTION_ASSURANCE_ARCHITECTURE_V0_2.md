# VeriSigil v0.2 — Execution Assurance Architecture

**Status:** Proposed implementation baseline; not a certification or production-readiness claim.  
**Branch:** `feature/execution-assurance-gcc-v02`

## Product objective

VeriSigil provides an independently verifiable assurance boundary around consequential actions requested by autonomous or AI-assisted systems. It binds identity, authority, policy evidence, the exact action payload, authorization, downstream enforcement evidence, and outcome into a traceable lifecycle.

VeriSigil complements—not replaces—customer IAM, sanctions-screening providers, AML systems, payment processors, policy owners, human approvers, or regulators.

## Design principles

1. **Exact-action binding:** approval is bound to a canonical representation of the exact transaction, not a generic bearer token.
2. **Fail closed:** missing, stale, contradictory, unverifiable, expired, revoked, or unavailable required evidence cannot become permission.
3. **Independent enforcement:** the customer's protected execution gateway must verify the authorization before accepting the action. An observer or audit sidecar alone is insufficient.
4. **Single use and concurrency safety:** authorization consumption is atomic in durable storage across processes and regions where configured.
5. **Evidence truthfulness:** distinguish requested, evaluated, authorized, submitted, accepted, settled, rejected, reversed, and failed. VeriSigil must not infer settlement from authorization or submission.
6. **Separation of duties:** policy authors, approvers, operators, service identities, and auditors receive distinct scoped permissions.
7. **Tenant isolation:** every durable object is tenant-scoped; cross-tenant access is denied and tested.
8. **Policy provenance:** evidence records policy identifier, immutable version/digest, jurisdiction, effective interval, source references, screening provider/result reference, and evaluation timestamp.
9. **Human override integrity:** preserve original decision and record override identity, authority, reason, scope, expiry, approvals, and subsequent action. An override never rewrites history.
10. **Sovereign deployment:** customer-controlled key custody, data location, retention, export, and operational boundaries are explicit deployment choices.
11. **Interoperability:** use versioned, documented APIs and signed evidence envelopes suitable for payment gateways, orchestration systems, SIEM, case management, and audit workflows.
12. **Honest assurance claims:** cryptographic integrity proves that signed evidence has not changed under the relevant key assumptions; it does not prove that external screening data was correct or that every bypass path is impossible.

## Execution lifecycle

1. **Intent received:** accept a tenant-scoped transaction intent from an authenticated workload.
2. **Canonicalize and bind:** create a versioned envelope covering transaction ID, tenant, agent/workload identity, action, source/destination, amount/currency where applicable, payload digest, idempotency key, requested execution boundary, and validity window.
3. **Resolve authority:** verify agent identity, active credential/key, delegation, scope, resource, limits, revocation and expiry.
4. **Resolve policy:** load the institution-approved policy version and jurisdictional configuration. Verify policy digest and effective time.
5. **Collect required evidence:** reference sanctions/AML screening and other required controls. Preserve provider, list/version, result reference, timestamps, subject/transaction coverage, and freshness. VeriSigil does not invent or replace screening results.
6. **Human governance:** obtain independent approval when policy requires it. Reject self-approval where prohibited; preserve the complete override chain.
7. **Decision:** return ALLOW, DENY, REQUIRE_HUMAN_APPROVAL, or INDETERMINATE. Only ALLOW can progress to authorization.
8. **Issue action-bound authorization:** signed, short-lived, single-use, tenant-scoped, audience/boundary-specific, and bound to the exact intent digest, policy digest, authority version, decision evidence, nonce and expiry.
9. **Enforce at gateway:** verify signature/key status, tenant, audience, boundary, payload digest, policy/authority freshness, expiry, nonce and single-use state immediately before the protected action. Failure or unavailable required assurance means no execution.
10. **Record downstream result:** accept authenticated evidence from the downstream executor/processor. Distinguish SUBMITTED, ACCEPTED, SETTLED, FAILED, REJECTED, REVERSED and UNKNOWN.
11. **Seal evidence:** produce a signed, hash-linked evidence record and durable event history; support independent verification and export.

## Evidence object minimum

- schema/version and unique evidence ID
- tenant ID and transaction ID
- agent/workload identity and credential/key identifier
- canonical intent digest and payload digest
- action type, resource/target and execution boundary
- authority/delegation reference and version
- policy ID, version, digest, jurisdiction and effective interval
- required control references, provider and screening result provenance
- decision, reasons, checks, timestamps and validity
- human approval/override chain where applicable
- authorization ID, audience, nonce, issue/expiry and consumption result
- downstream executor identity, correlation ID and authenticated outcome
- signing key ID, algorithm, signature and previous-event hash

Do not put full sensitive payment or personal data into immutable evidence by default. Prefer data minimization, protected references, keyed digests where appropriate, and tenant-controlled retention.

## Required components

| Component | Responsibility | Durable requirement |
|---|---|---|
| Intent Envelope | Canonical transaction binding | Immutable intent record |
| Identity & Authority Adapter | Agent, workload, delegation and revocation | Tenant-scoped durable authority |
| Policy Registry | Approved rules and version history | Immutable policy versions |
| Evidence Adapter | Screening and external control provenance | Durable references and freshness |
| Human Governance | Approval and override workflow | Append-only approval history |
| Authorization Service | Short-lived action-bound grant | Atomic issue/consume/revoke |
| Enforcement Gateway SDK/API | Verify at actual execution boundary | Fail-closed, replay-safe |
| Outcome Adapter | Downstream state and settlement evidence | Authenticated outcome events |
| Evidence Verifier | Independent signature/hash/chain verification | Offline verification material |
| Audit Export | Evidence package and event chronology | Controlled export and retention |

## Trust boundaries and failure semantics

- Client-to-VeriSigil API: authenticated workload identity, tenant binding, request size limits, rate limits.
- VeriSigil-to-policy/screening provider: authenticated transport, signed or authenticated responses, provenance and freshness.
- VeriSigil-to-database: service credentials held server-side; least privilege; RLS and tenant constraints.
- Gateway-to-executor: mutually authenticated service identity and exact payload digest binding.
- Signing keys: KMS/HSM or customer-controlled key custody in production; key rotation, revocation, algorithm agility and audit.
- Database timeout after consume: treat result as ambiguous; do not issue a second grant or retry execution blindly. Resolve by querying durable authorization state and idempotency key.
- Evidence unavailable: INDETERMINATE / HOLD; never silently ALLOW.
- Downstream timeout: outcome UNKNOWN until reconciled; never label SETTLED.
- Region/network partition: no cross-region fail-open. Availability design must explicitly choose safe degradation.

## GCC deployment model

A common core with separately governed jurisdiction packs:
- UAE: applicable CBUAE requirements, UAE targeted financial sanctions framework, UAE data-protection and sector rules.
- Saudi Arabia: applicable SAMA requirements, Saudi AML/CTF and sanctions obligations, PDPL and transfer regulation, sector-specific controls.
- Oman: applicable CBO requirements, AML/CTF and sanctions obligations, Oman PDPL and executive regulation.
- Other GCC jurisdictions: add only after legal/regulatory mapping and customer validation.

A jurisdiction pack is a versioned configuration and evidence schema, not a claim that VeriSigil itself certifies compliance. Each institution's legal/compliance function approves its own policies.

## Non-goals and prohibited claims

- VeriSigil is not a sanctions-list provider or legal decision-maker.
- VeriSigil does not guarantee regulatory compliance or eliminate all bypass paths.
- A SHA-256 hash alone is not immutability.
- A signed receipt does not prove external data truth.
- An authorization receipt does not prove downstream execution or settlement.
- A post-execution log is not pre-execution enforcement.
- No live payment, customer record, or production credential is used in development acceptance tests.

## Delivery gates

1. Contract and canonicalization unit tests.
2. Durable tenant-scoped schema, RLS, grants and migration review.
3. Identity/authority and policy version integration.
4. Synthetic screening-evidence provenance and freshness tests.
5. Human override lifecycle and separation-of-duties tests.
6. Atomic authorization consumption under concurrent independent API instances.
7. Gateway integration proving changed payload, expired token, revoked key and replay are rejected.
8. Restart, timeout ambiguity and recovery tests.
9. Downstream outcome reconciliation tests.
10. Security review, threat model, operational runbooks and customer-controlled deployment validation.

A gate is complete only when its evidence artifact is recorded and independently reproducible.
