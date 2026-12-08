# VeriSigil × Astrynn — Partnership Architecture v0.1

**Status:** Proposed design baseline; not an implemented integration.  
**Initial demonstration:** Synthetic O1 → O2 authority-change verification scenario.

## 1. Purpose and boundaries

This document defines a bounded collaboration boundary between VeriSigil AI and Astrynn Holdings. Each party contributes independently owned capabilities to a customer-specific assessment while retaining separate systems, intellectual property, operational control, and evidence provenance.

This is an architecture proposal. It does not assert a live connector, software integration, joint deployment, or unverified enforcement capability.

Principles:
- Each party retains its pre-existing software, methods, models, data, documentation, marks, and know-how.
- Each party is responsible only for work assigned in a written statement of work (SOW).
- Every assertion and evidence item retains its source, producer, version, timestamp, and integrity status where available.
- Partner output is an input to evaluation, not automatic proof that another party's controls operated correctly.
- Use synthetic or explicitly approved, minimized data only.
- No shared production credentials, administrative access, deployment rights, or authority to bind the other party by default.
- Clearly distinguish implemented, tested, demonstrated, planned, and unverified capabilities.

## 2. Logical architecture

```text
                 CUSTOMER / ASSESSMENT SPONSOR
                              |
                 Approved scope, constraints,
                 objectives and acceptance criteria
                              |
                  JOINT ASSESSMENT COORDINATION
                   scope / schedule / evidence plan
                       /                  \
                      /                    \
          ASTRYNN-OWNED DOMAIN       VERISIGIL-OWNED DOMAIN
          -------------------       ----------------------
          Authority/workflow        Identity and authority
          context and analysis      evidence assessment
          Institutional assurance  Execution-boundary review
          Partner-originated        Integrity/provenance checks
          findings                              |
                      \                    /
                       \                  /
                    EXPLICIT EVIDENCE EXCHANGE
                  (versioned, minimized package)
                              |
                   JOINT FINDINGS / ASSESSMENT
                 source attribution / limitations /
                  responsibilities / acceptance proof
                              |
                    CUSTOMER-OWNED REPORT
```

This is a collaboration and evidence-exchange model, not a runtime dependency. Start with offline file exchange using synthetic fixtures.

## 3. Responsibility boundaries

### Astrynn Holdings
Subject to confirmation by Astrynn and the SOW:
- Provide agreed authority, workflow, institutional-assurance, or governance context.
- Help define the authority-change scenario and expected business/control outcomes.
- Produce partner-originated findings with source references, versions, and limitations.
- Lead or support agreed customer discovery and enterprise opportunity qualification.

Any Astrynn product names, interfaces, or technical capabilities must be confirmed by Astrynn before being represented as committed components.

### VeriSigil AI
Subject to demonstrated capability and the SOW:
- Define the synthetic O1 → O2 scenario and evidence requirements.
- Assess identity, delegated authority, scope/parameter binding, integrity, and execution-boundary evidence within verified product capability.
- Produce VeriSigil-originated findings and a versioned evidence record.
- Document what was tested, passed, failed, not tested, and remains unproven.

### Joint
- Agree customer problem, scope, exclusions, success criteria, evidence plan, and accountable leads.
- Preserve originating-party evidence and attribution.
- Approve customer-facing language and use of names/logos.
- Agree fees, expenses, payment milestones, liability allocation, and change control in the SOW.

No responsibility is assigned merely by this architecture document.

## 4. O1 → O2 synthetic scenario

The initial fixture models a change from original authority state **O1** to proposed successor authority state **O2**. It must be version-controlled and synthetic.

Required fixture elements:
- Scenario identifier and fixture version.
- O1 and O2 principal/agent references and authority scopes.
- Authority-change event and asserted effective time.
- Action/operation being evaluated.
- Evidence references and expected issuers.
- Policy rules and expected-result matrix.
- Negative cases: missing evidence, invalid issuer, expired authority, scope expansion, altered parameters, replayed evidence, and ambiguous succession.
- Explicit expected outcome for each case.

No real customer identities, credentials, production records, or live authority tokens belong in the fixture.

## 5. Proposed evidence exchange contract

The first exchange is a versioned JSON package. This is a proposed contract, not an existing API.

| Field | Purpose |
|---|---|
| `contract_version` | Exchange schema version |
| `assessment_id` | Shared project identifier |
| `scenario_id` | Synthetic scenario identifier |
| `producer` | Originating organization and component |
| `produced_at` | UTC timestamp |
| `subject` | Synthetic O1/O2 subject references |
| `authority_change` | Declared transition and scope |
| `evidence_items` | Source, issuer, timestamp, digest, media type |
| `findings` | Assertion, status, rationale, limitations |
| `integrity` | Package digest and signature metadata, when implemented |
| `limitations` | Untested or unsupported areas |

Contract rules:
- Preserve producer/source attribution for each evidence item.
- Do not treat an unsigned assertion as a cryptographically authenticated fact.
- Reject or quarantine unknown schema versions; do not silently coerce them.
- Record missing, malformed, stale, duplicated, or conflicting evidence.
- A digest establishes byte-level consistency relative to that digest; it does not prove truth, authority, or correctness.
- A signature authenticates only the signed statement under the configured key and trust policy.

## 6. Verification flow

1. Load the pinned synthetic fixture and schema version.
2. Validate package structure and required fields.
3. Bind evidence to its stated producer and source.
4. Verify available digests/signatures against an explicit trust policy.
5. Evaluate O1 and O2 scopes against scenario policy rules.
6. Evaluate the requested action and exact parameters against proposed authority.
7. Run positive and negative tests, including replay and tampering.
8. Produce a VeriSigil result with evidence references, rule identifiers, test version, and limitations.
9. Preserve Astrynn findings separately and link them by assessment/scenario ID.
10. Assemble a joint report attributing each conclusion to its producer.

Do not describe a result as runtime blocking, production enforcement, regulatory certification, or successful end-to-end integration unless that exact behavior has been implemented and independently tested.

## 7. Trust and security boundary

- Initial environment: local or isolated test environment with synthetic data.
- No production database, customer network, model endpoint, or third-party credential in phase one.
- Exchange packages through an agreed access-controlled channel.
- Test tenant/project isolation rather than assuming it.
- Keep secrets out of fixtures, reports, logs, and Git.
- Define retention, deletion, access, incident notification, and permitted-use rules in the NDA/SOW.
- Each party independently validates evidence on which it relies.
- Any later API integration requires a separate interface specification, threat model, authentication/authorization design, review, and written approval.

## 8. Joint paid assessment

**Working name:** Enterprise AI Authority & Execution Assurance Assessment.

A five-business-day delivery may be proposed only after scope, evidence availability, customer access, staffing, and payment are confirmed. It is not a guaranteed service-level commitment.

Potential work packages:
1. Discovery and authority/system-boundary mapping.
2. Synthetic or customer-approved evidence collection.
3. Authority-change and execution-boundary assessment.
4. Findings, evidence register, limitations, and remediation priorities.
5. Readout and scoped proposal for a controlled pilot or follow-on engagement.

Each customer SOW must define scope, systems, deliverables, acceptance criteria, named leads, customer dependencies, access requirements, fees, expenses, currency/taxes, payment milestones, change control, IP/data rights, confidentiality, retention, liability, termination, and approval of external statements.

## 9. IP, commercial and governance safeguards

This architecture is not a partnership agreement and creates no legal obligations. Execute a mutual NDA and definitive partnership framework before confidential technical disclosure or joint customer work.

The definitive documents should provide that:
- Background IP and independently developed tools/know-how remain with their originating party.
- Any licence is narrow, written, and project-specific.
- Ownership and permitted use of jointly created deliverables are agreed before work begins.
- Customer deliverables, reusable methods, improvements, and derivative works are addressed separately.
- Pricing and revenue allocation are agreed per opportunity/SOW and reflect documented contributions.
- No exclusivity, agency, employment, joint venture, or authority to bind the other party arises unless expressly agreed in writing.
- Neither party may make warranties, commitments, or public claims for the other without written approval.
- Customer data and partner confidential information are not used for model training or unrelated purposes without explicit written authorization.

## 10. Delivery stages and gates

| Stage | Deliverable | Exit gate |
|---|---|---|
| 0. Governance | Mutual NDA and partnership framework | Signed by both parties |
| 1. Scenario | Versioned O1 → O2 fixture, schema, rules, expected matrix | Reproducible and reviewed |
| 2. Verification core | Evidence validation and deterministic evaluation | Positive/negative tests pass |
| 3. Evidence record | Verification record, manifest, report, provenance links | Integrity and attribution tests pass |
| 4. Partner exchange | Sanitized package and Astrynn findings | Both parties review boundaries |
| 5. Customer assessment | Customer SOW and paid engagement | Scope, payment, access, acceptance agreed |
| 6. Optional integration | Interface spec and threat model | Separate written authorization and test plan |

No deployment, production integration, schema migration, external credential exchange, or live customer-system modification is included in this initial scope.

## 11. v0.1 architecture acceptance checklist

- [ ] O1 → O2 fixture and expected outcomes are deterministic and versioned.
- [ ] Evidence schema identifies producer, source, version, timestamp, and integrity metadata.
- [ ] Negative cases cover missing, altered, expired, replayed, and out-of-scope evidence.
- [ ] Findings are attributable to Astrynn or VeriSigil; joint conclusions are labelled.
- [ ] No partner output silently overrides the other party's result.
- [ ] Demonstration requires no production connection or live credential.
- [ ] Report distinguishes tested results from assumptions and unverified claims.
- [ ] NDA, IP, commercial, and SOW approvals precede confidential exchange or paid delivery.

## 12. Current status and non-claims

- Proposed partnership architecture baseline only.
- No live Astrynn–VeriSigil software integration is asserted.
- No Astrynn endpoint, schema, or product behavior is assumed to exist.
- O1 → O2 verification is a build/validation target; readiness requires tests and review.
- No customer assessment, commercial commitment, certification, or production enforcement is claimed.

**Next engineering artifact:** implement the versioned synthetic O1 → O2 fixture, evidence schema, policy rules, and expected-result matrix as a separate reviewable work package.
