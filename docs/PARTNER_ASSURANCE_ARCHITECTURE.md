# Partner Assurance Architecture

**Status:** Proposed architecture for technical review  
**Product phase:** PROVE  
**Scope:** Bounded partner-assisted assessment; no live integration or customer deployment is implied.

## 1. Purpose

This document defines a vendor-neutral pattern for collaborating with an external technology or assurance partner while preserving independent system ownership, evidence attribution, customer authorization, and VeriSigil's declared execution-boundary scope.

It is an architectural proposal. It does not establish a partnership, transfer intellectual property, authorize access, or represent that an integration has been implemented.

## 2. Design principles

1. **Independent systems:** Each organization operates and controls its own technology, infrastructure, credentials, and development lifecycle.
2. **Explicit boundaries:** Data, requests, evidence, and responsibilities cross organizational boundaries only through documented and approved interfaces.
3. **Minimum disclosure:** Exchange only the information necessary for the agreed assessment.
4. **Synthetic-first evaluation:** Use synthetic fixtures and isolated staging environments by default.
5. **Evidence attribution:** Preserve the origin, version, execution conditions, and limitations of each artifact.
6. **No implied authority:** A partner's assessment output is not automatically an authorization to execute an action.
7. **Fail closed:** Missing, stale, invalid, contradictory, or unverifiable required evidence must not be interpreted as approval.
8. **Claim discipline:** Distinguish design, implementation, test execution, demonstration, and independent verification.

## 3. Logical architecture

```text
                 CUSTOMER-DEFINED WORKFLOW
                           |
             Scope, authority and acceptance
                           |
              +------------+------------+
              |                         |
       PARTNER SYSTEM              VERISIGIL
       Independent                  Independent
       assessment                   execution-boundary
       and evidence                 assurance
              |                         |
       Partner findings          Identity / authority
       and provenance            / action binding
              |                         |
              +------------+------------+
                           |
                 APPROVED EVIDENCE EXCHANGE
                           |
              Provenance and boundary checks
                           |
                 JOINT ASSESSMENT RECORD
                           |
             Customer review and acceptance
```

The diagram represents logical responsibilities, not a deployed topology or a direct system-to-system connection.

## 4. Responsibility boundaries

### 4.1 Partner-controlled domain

The partner remains responsible for:
- Its own identity, authority, governance, or workflow assessment capabilities.
- The accuracy and provenance of evidence it originates.
- Its internal security controls and access decisions.
- The implementation and limitations of its own products.
- Explicitly assigned assessment deliverables.

No partner capability is presumed to exist or to have passed validation until supported by its own evidence.

### 4.2 VeriSigil-controlled domain

VeriSigil remains responsible for its own declared capabilities, including:
- Tenant-scoped agent identity and Cryptographic Passport functions.
- Runtime authority evaluation within the declared workflow.
- Action and parameter binding.
- Authorization commitment and one-time consumption mechanisms.
- Signed receipt generation and verification.
- The documented actuator integration boundary.

The current evidence baseline governs the status of these capabilities. In particular, receipt signing does not establish source-data truth, authorization issuance does not prove a downstream side effect was controlled, and staging health does not establish production readiness.

### 4.3 Customer-controlled domain

The customer remains responsible for:
- Defining the protected workflow and business authority model.
- Authorizing data access and any technical integration.
- Selecting and controlling downstream systems and actuators.
- Defining business acceptance criteria and operational risk tolerance.
- Approving any pilot or production use.

## 5. Evidence exchange contract

Any future exchange should use a versioned, documented contract. The following fields are proposed; the exact schema must be separately specified and approved before implementation.

| Field | Purpose |
|---|---|
| `schema_version` | Identifies the exchange contract |
| `artifact_id` | Stable identifier for the evidence artifact |
| `originating_party` | Identifies the organization that produced it |
| `originating_system` | Identifies the source system or assessment tool |
| `workflow_id` | Identifies the agreed assessment workflow |
| `subject_reference` | Non-secret reference to the assessed subject |
| `event_type` | Describes the evidence event or finding |
| `observed_at` | Records the observation time |
| `source_version` | Identifies the source build or methodology version |
| `evidence_digest` | Integrity reference for the exchanged artifact |
| `assurance_status` | Uses an agreed status vocabulary |
| `limitations` | Records assumptions and known gaps |
| `correlation_id` | Links related artifacts across the assessment |

The exchange must not include private keys, raw credentials, unrestricted customer records, or proprietary source code. Sensitive payloads should remain in the originating party's controlled environment unless a separate customer-approved transfer is necessary.

A digest alone does not establish authorship, truth, or authorization. Where authenticity is required, the contract must specify trusted signer identity, key lifecycle, signature profile, and independent verification procedure.

## 6. Reference scenario: O1 to O2 authority change

The first bounded joint examination may use a synthetic authority-change scenario:

1. Establish synthetic actor, workflow, authority state O1, and exact proposed action.
2. Record the initial assessment and the evidence supporting it.
3. Introduce a defined change to authority state O2.
4. Re-evaluate the relevant authority and conditions.
5. Attempt to use any prior authorization under the changed conditions.
6. Verify whether the declared policy preserves or defeats the prior standing.
7. Confirm that stale, revoked, mismatched, expired, or already-consumed authorization is refused where required.
8. Independently inspect the resulting evidence.
9. If actuator enforcement is within scope, test it against a disposable synthetic sink with independently observable outcomes.

The scenario must explicitly define whether O1 to O2 preserves, limits, or revokes each relevant authority. The result must not be inferred merely from a change in organizational ownership or role.

### Required test record

Each run should retain:
- Test identifier and protocol version.
- Source commit and build identifier.
- Environment and configuration identity.
- Synthetic fixture identifiers.
- Initial and changed authority conditions.
- Exact action and parameter digest.
- Expected outcome and observed outcome.
- Raw status and redacted response evidence.
- Independent verification result.
- Cleanup result and known limitations.

A blocked test is not a pass. A mock test is not live integration evidence.

## 7. Security and isolation requirements

Before any live partner integration:
- Use a dedicated isolated staging environment.
- Use synthetic identities, keys, records, and actions.
- Verify the target database and API environment before execution.
- Restrict network paths and credentials to the declared test boundary.
- Apply least-privilege, tenant-scoped access.
- Do not share private keys or service-role secrets.
- Ensure logs and evidence artifacts do not contain secrets.
- Define timeout, retry, replay, revocation, and ambiguous-outcome handling.
- Define data retention and cleanup.
- Require explicit authorization before accessing customer or production systems.

## 8. Integration gates

| Gate | Required proof | Status |
|---|---|---|
| G0 — Agreement and scope | Written authorization, owners, boundaries, and test scope | Not assessed here |
| G1 — Protocol definition | Versioned exchange schema and trust model reviewed by both parties | Proposed |
| G2 — Synthetic exchange | Synthetic artifacts exchanged and provenance checked | Not run |
| G3 — O1 to O2 assessment | Reproducible scenario with expected/observed outcomes | Not run |
| G4 — VeriSigil persistence and replay | API-level persistence, restart, and independent-instance tests | Refer to current evidence baseline |
| G5 — Authority re-derivation | Paired standing-preserving and standing-defeating tests | Not proven in current baseline |
| G6 — Actuator boundary | Independent verifier and disposable sink acceptance tests | Not proven in current baseline |
| G7 — Customer pilot | Customer authorization, SOW, security approval, and acceptance criteria | Not authorized |

No gate may be marked complete from source inspection or a written design alone.

## 9. Assessment output

A joint assessment record should contain:
- Executive summary and precise scope.
- System and responsibility boundaries.
- Evidence inventory and provenance.
- Test protocol and execution conditions.
- Findings with severity and supporting artifacts.
- Explicit limitations and untested assumptions.
- Remediation recommendations.
- Acceptance status for each criterion.
- Separate attribution for each party's contribution.

The report must not be described as regulatory certification, legal advice, a universal security guarantee, or proof of controls outside the tested boundary.

## 10. Change control

Changes to the exchange schema, trust model, signer identity, action semantics, or enforcement boundary require:
1. A versioned proposal.
2. Security and compatibility review.
3. Approval by the responsible system owners.
4. Synthetic regression tests.
5. Retained evidence tied to the exact source version.

No integration should silently change existing VeriSigil receipt formats, signing semantics, authority rules, or customer execution behaviour.

## 11. Current limitations and claim controls

The repository's controlling evidence baseline and claims registry supersede this proposal for present capability status.

Until the corresponding evidence gates pass, do not claim:
- End-to-end API-to-database receipt persistence.
- Restart recovery or independent-instance replay prevention.
- Complete live authority re-derivation.
- Downstream actuator enforcement.
- Production-wide prevention or regulatory certification.
- A completed partner integration.

## 12. Next authorized steps

1. Review this architecture internally.
2. Agree a non-confidential technical scope with the prospective partner.
3. Execute appropriate confidentiality and partnership agreements before protected disclosures.
4. Approve the evidence-exchange schema and O1 to O2 test protocol.
5. Run synthetic-only interoperability tests in isolated staging.
6. Review evidence and limitations before considering a customer-specific assessment.

**Document status:** Proposed design only. No partnership, integration, customer authorization, or deployment is asserted by this document.
