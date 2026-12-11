# GCC Jurisdiction Pack Framework — VeriSigil v0.2

**Status:** Architecture template only. Not legal advice, a regulatory interpretation, or a compliance certification.

## Common model

Jurisdiction packs configure the institution's own approved controls. The shared engine handles versioning, effective dates, evidence provenance, exact-action binding, authorization and proof verification.

Each pack must contain:
- jurisdiction and regulator references
- applicable institution types and product scope
- policy owner and approval record
- policy ID, immutable version and digest
- effective-from/effective-to timestamps
- screening providers and approved list/source versions
- required parties and data fields for screening
- screening freshness/expiry requirements
- escalation and human-approval thresholds
- data minimization, retention, residency and transfer constraints
- exception and override rules
- test fixtures and regulator/customer review evidence

## Initial jurisdiction workstreams

| Workstream | Regulatory mapping to validate | Product configuration to build |
|---|---|---|
| UAE | CBUAE requirements for relevant licensed institutions; UAE targeted financial sanctions; applicable UAE data-protection and sector rules | Payment screening evidence references, pre-completion control point, sanctions escalation, UAE tenant data and transfer profile |
| Saudi Arabia | Applicable SAMA rules; AML/CTF and sanctions obligations; Saudi PDPL and transfer regulation; sector-specific requirements | Screening provenance, institution-specific approval matrix, data classification and transfer profile |
| Oman | Applicable CBO rules; AML/CTF and sanctions obligations; Oman PDPL and executive regulation | Screening provenance, approval matrix, data classification, local deployment and retention profile |

## Guardrails

1. Do not hard-code legal conclusions into generic application code.
2. Do not represent a provider response as an independently verified sanctions determination unless its authenticity, scope and freshness have been validated.
3. Store a reference and digest for sensitive external evidence where full source data should remain in the institution's controlled system.
4. Make list/version, provider, query scope, timestamp and result status explicit.
5. Treat missing, stale, conflicting or unavailable required screening as INDETERMINATE/HOLD.
6. A human override must not erase the original control result and must comply with the institution's approved authority matrix.
7. Country packs require review and sign-off by qualified local legal/compliance personnel before customer use.
8. Cross-border data transfers and hosting location must be assessed against applicable laws and contracts; do not assume a single blanket residency rule.

## Acceptance tests per pack

- policy version and digest are reproducible
- effective date and expiry are enforced
- wrong jurisdiction or institution profile is rejected
- stale or missing screening evidence produces HOLD
- evidence provider/source/version and transaction coverage are bound to the intent
- override authority and separation of duties are enforced
- tenant data isolation is verified
- export and retention settings match the approved deployment profile
