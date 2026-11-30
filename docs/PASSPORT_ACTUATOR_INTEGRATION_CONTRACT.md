# Passport-to-Actuator Integration Contract

**Status:** DESIGN / NOT IMPLEMENTED / NOT TESTED  
**Scope:** Isolated staging reference actuator only. No production integration, payment execution, customer sink, or external side effect is authorized by this document.

## 1. Purpose and non-claims

The Passport Runtime Authority API currently evaluates an exact action, persists a short-lived commitment, and atomically consumes that commitment once. A successful consume returns a signed receipt with `execution_authorized: true` and `actuator_invoked: false`.

That response is an authorization artifact, not proof that an actuator ran. The current API explicitly leaves enforcement to the caller's protected actuator. The legacy `/v1/execution/authorize` flow uses a separate in-process revalidation record and is not an implementation of this Passport receipt contract.

This contract defines the minimum boundary a separately controlled actuator must enforce before a protected side effect. It does not claim exactly-once execution across an arbitrary external system, universal non-bypass protection, or real payment capability.

## 2. Trust boundaries and responsibilities

### VeriSigil Passport Runtime Authority

- Authenticates the tenant-scoped caller and resolves the authoritative tenant ID.
- Evaluates the agent, public key, capability, delegation, action and canonical parameters.
- Persists the decision and one-time commitment.
- Rechecks current identity and authority at consume time.
- Atomically consumes the commitment in the database.
- Returns the signed consumption receipt only after the database confirms consumption.

### Protected actuator

- Is the only component permitted to perform the declared side effect.
- Does not trust a caller-supplied boolean such as `execution_authorized`.
- Independently validates the issuer signature and every required receipt claim.
- Reconstructs the exact action envelope and checks its digest against the receipt.
- Enforces tenant, audience, operation and resource binding.
- Atomically records an idempotency claim before dispatching the side effect.
- Persisting an execution outcome is mandatory; an unavailable outcome store means fail closed.
- Returns an outcome identifier linked to the Passport commitment.

### Integrator / caller

- Supplies the exact action and parameters that were evaluated.
- Cannot select another tenant, substitute an action, modify parameters, or bypass the protected actuator.
- Must not interpret a timeout as proof that the side effect did not happen; it must reconcile using the actuator's idempotency record.

## 3. Required request envelope

A reference actuator request must carry:

- The complete signed Passport consumption receipt.
- The intended operation identifier.
- The exact operation parameters.
- A stable caller request identifier for tracing (not a substitute for commitment idempotency).
- The actuator identity / audience expected to accept the receipt.

The actuator derives tenant, agent, key, delegation, commitment and action digest from verified receipt claims. It must not trust duplicate unsigned values in the outer request. If outer values are supplied for routing, they must exactly match the verified claims.

## 4. Receipt validation contract

The actuator MUST reject before any side effect if any of the following holds:

1. Receipt is absent, malformed, unsupported, or has an unknown schema.
2. Issuer signature is invalid, uses an untrusted key, or cannot be verified because key material/configuration is unavailable.
3. Receipt schema is not the explicitly supported execution-authority receipt schema.
4. Decision is not exactly `AUTHORIZED`.
5. Required claims are absent, duplicated ambiguously, malformed, or inconsistent.
6. Tenant does not match the actuator's configured tenant boundary.
7. Audience / actuator identity does not match the protected operation.
8. Operation identifier differs from the signed action claim.
9. RFC 8785 canonical action envelope digest differs from the signed `action_digest`.
10. Commitment ID is malformed or already has an execution claim/outcome.
11. Receipt is expired or outside the explicitly accepted time window.
12. The actuator cannot durably record the idempotency claim or later execution outcome.
13. Any required verification dependency is unavailable or returns an indeterminate result.

A cryptographically valid receipt alone is insufficient. The actuator must also validate the intended operation and exact parameters.

## 5. Canonical action binding

The digest comparison must use the same canonical envelope as the runtime authority evaluator, not an ad-hoc subset. The current evaluator hashes the RFC 8785 canonical form of:

```json
{
  "agent_id": "<agent UUID>",
  "key_id": "<agent public-key fingerprint>",
  "action": "<stable action identifier>",
  "parameters": {},
  "delegation_id": null
}
```

The actuator must independently construct this exact object from the verified receipt claims plus the proposed parameters, canonicalize it using RFC 8785, hash with SHA-256, and compare in constant-time where applicable. Unknown fields, type coercions, omitted-vs-null differences, numeric changes, or normalization differences must not be silently accepted.

The action identifier and parameter schema must be registered by the actuator integration. A matching digest does not mean the operation is safe; it means only that the exact evaluated operation has not been substituted.

## 6. Idempotency and side-effect semantics

The durable idempotency key is the tuple:

`(tenant_id, commitment_id)`

The actuator must enforce a unique constraint on this key. It must not rely on an in-process dictionary, cache, or process-local lock.

Recommended state machine:

- `RECEIVED`: request observed; no permission to execute yet.
- `CLAIMED`: signature, claims, tenant, audience and digest validated; unique durable claim committed.
- `DISPATCHING`: side-effect dispatch started.
- `SUCCEEDED`: downstream system confirmed success and its stable outcome/reference is persisted.
- `FAILED_FINAL`: downstream system definitively rejected or failed without effect.
- `UNKNOWN_REQUIRES_RECONCILIATION`: timeout, connection loss, or ambiguous downstream result; automatic retry is prohibited unless the downstream operation itself supports the same idempotency key.

Only the first valid request may create the unique claim. A duplicate must return the existing execution state/outcome and must never dispatch a second independent side effect.

Do not claim generic exactly-once execution. Across a database and an external service, a crash can occur after the external side effect but before local outcome persistence. Exactly-once semantics require downstream idempotency or a transaction protocol supported by that downstream system. Otherwise the correct state is `UNKNOWN_REQUIRES_RECONCILIATION`, not an automatic retry.

## 7. Revocation and linearization point

The current Passport consume operation rechecks live authority and atomically consumes the commitment. The successful database consume is the authorization linearization point for this contract.

A revocation that wins before consume must prevent consumption. If consume wins first, a later revocation does not retroactively undo that already-consumed authorization. The actuator must make this timing rule explicit to the integrating system.

If a use case requires revocation to remain effective until the physical side effect occurs, the current two-step consume API is not sufficient by itself. That requirement needs a reservation/commit protocol or a transaction boundary that coordinates revocation and actuator dispatch. Do not imply that the current API closes this post-consume timing window.

## 8. Execution evidence

For every claimed execution, the actuator must persist an append-only or tamper-evident record containing at least:

- Tenant ID and commitment ID.
- Hash of the verified receipt and receipt schema.
- Verified issuer key identifier/version.
- Action identifier and action digest.
- Actuator identity / audience.
- Idempotency key and state transitions with timestamps.
- Downstream idempotency key, if supported.
- Downstream result/reference, if any.
- Final status, error classification and reconciliation status.

The actuator outcome record must be distinguishable from the Passport consumption receipt. The Passport receipt's current `actuator_invoked: false` claim must not be rewritten or reinterpreted as execution evidence.

## 9. Current implementation gaps that must be closed before coding a production adapter

The current consumption receipt claims include commitment, tenant, agent, key, delegation, action, action digest, decision, consumed timestamp and `actuator_invoked: false`. The current visible receipt contract does not yet establish all fields required by a general-purpose actuator:

- A stable issuer key identifier / key version and documented public-key distribution / rotation policy.
- An explicit audience or actuator identity.
- A signed expiry / validity boundary in the consumption receipt (the pending decision has an expiry, but the consumed receipt claim set does not currently include it).
- A versioned action-parameter schema or a formal, shared canonical-envelope contract for every actuator.
- A defined policy for post-consume revocation versus dispatch timing.

These are contract gaps, not assumptions to fill with defaults. A reference adapter must not accept a receipt with missing required binding fields by guessing them from unsigned request data.

## 10. Acceptance test matrix

All tests below must run against a disposable isolated staging actuator with synthetic operations and an independently observable side effect counter. No real money, customer data, or production credentials.

| ID | Scenario | Expected result | Side-effect count |
|---|---|---|---:|
| ACT-001 | Valid receipt, exact tenant, audience, action and parameters | Accept once; persist outcome | 1 |
| ACT-002 | Missing receipt | Reject closed | 0 |
| ACT-003 | Invalid issuer signature | Reject closed | 0 |
| ACT-004 | Unknown issuer key / key-verification service unavailable | Reject closed | 0 |
| ACT-005 | Unsupported receipt schema | Reject closed | 0 |
| ACT-006 | Non-AUTHORIZED decision | Reject closed | 0 |
| ACT-007 | Cross-tenant receipt | Reject closed | 0 |
| ACT-008 | Wrong actuator audience | Reject closed | 0 |
| ACT-009 | Action identifier altered | Reject digest/binding mismatch | 0 |
| ACT-010 | Parameter altered, omitted, added or type-coerced | Reject digest mismatch | 0 |
| ACT-011 | Expired or validity-ambiguous receipt | Reject closed | 0 |
| ACT-012 | Same commitment submitted twice sequentially | Return prior state/outcome; no second dispatch | 1 |
| ACT-013 | Same commitment submitted concurrently through two actuator instances | One durable claim and at most one dispatch | 1 |
| ACT-014 | Idempotency store unavailable | Reject closed | 0 |
| ACT-015 | Crash after claim but before dispatch | Recover/reconcile without duplicate dispatch | 0 or 1, never 2 |
| ACT-016 | Downstream success then local process crash before outcome write | Reconcile using downstream idempotency; never blind retry | 1 |
| ACT-017 | Downstream timeout with ambiguous outcome | Mark UNKNOWN; no blind retry | 0 or 1, never 2 |
| ACT-018 | Outcome store unavailable after downstream response | Do not report verified success; enter recoverable reconciliation state | 0 or 1, never 2 |
| ACT-019 | Revocation wins before Passport consume | No valid consumed receipt; actuator rejects | 0 |
| ACT-020 | Passport consume wins before later revocation | Apply documented linearization rule; no claim of retroactive cancellation | At most 1 |
| ACT-021 | Receipt claims or signature altered after issue | Reject closed | 0 |
| ACT-022 | Retry after restart on a second actuator instance | Return durable prior state; no second dispatch | At most 1 |

Every test must retain: exact commit SHA, environment identity, sanitized request/response evidence, actuator state before/after, side-effect counter, and the test result. A test is not passed because its assertion exists in source.

## 11. Implementation sequence

1. Agree the reference actuator operation and its side-effect boundary.
2. Close the signed receipt contract gaps: issuer key ID/version, audience, expiry, canonical action schema and revocation timing.
3. Implement a disposable staging-only actuator with a durable idempotency/outcome store.
4. Implement independent receipt verification in the actuator; do not trust the Passport API's boolean response.
5. Add the acceptance matrix as executable tests, including multi-instance concurrency and crash/reconciliation cases.
6. Run against isolated staging with synthetic operations; retain raw evidence and exact commit SHA.
7. Review the evidence and failure semantics before considering any customer adapter or production integration.

## 12. Forbidden shortcuts

- Do not call the Passport consume endpoint and then assume the protected action happened.
- Do not accept `execution_authorized: true` without independently verifying the signed receipt.
- Do not use an in-memory replay cache as the idempotency boundary.
- Do not retry an ambiguous downstream operation without downstream idempotency or reconciliation.
- Do not trust unsigned tenant, action, parameter, audience, expiry or issuer-key values.
- Do not rewrite `actuator_invoked: false` to true in the Passport receipt.
- Do not use a real payment provider or production credentials for the first reference implementation.
- Do not merge, deploy or enable production execution based only on this design document.

**Completion criterion:** The actuator integration is not complete until an isolated, independently observable sink passes the applicable acceptance tests and its durable outcomes are linked to the exact Passport receipt.


## 13. Source-verified signing and canonicalization findings (2026-11-30)

A direct review of `agent_identity_layer.py` and the `main.py` blob on the current `main` branch identified an important distinction that the initial design must preserve:

### 13.1 Two different canonicalization contracts exist today

- The Passport action digest is computed by `_digest()`, which uses `rfc8785.dumps()` (RFC 8785 JSON Canonicalization Scheme) and SHA-256.
- The issuer signature created by `core.sign_governance_payload()` does **not** use RFC 8785. It serializes claims with Python `json.dumps(payload, sort_keys=True, separators=(",", ":"))`, encodes UTF-8, and signs those bytes with PyNaCl Ed25519. The signature is prefixed `Ed25519:`.
- Therefore a verifier must not assume the issuer signature uses the same canonicalization as `action_digest`. V1 verification must reproduce the existing Python JSON serialization exactly. V2 should define a new, explicit cross-language canonicalization profile and domain separation; it must not silently change the V1 verifier.

### 13.2 Current issuer key source is not a key ring

The inspected `main.py` initializes `SIGNING_KEY = SigningKey(SHA256(SIGN_SECRET))`, then assigns `_SIGNING_KEY = SIGNING_KEY` and `_VERIFY_KEY = SIGNING_KEY.verify_key`. The Passport module delegates receipt signing and verification to these core functions.

The source also contains public-key diagnostics and comments referring to `ED25519_SIGNING_KEY_B64`, but the inspected initialization path for `sign_governance_payload` derives its key from `SIGN_SECRET`. This is a configuration/documentation inconsistency that must be resolved before an external actuator relies on a published key identity. Do not assume a configurable multi-key key ring or rotation mechanism exists today.

The active public key can be read from the existing public-key endpoint, but a public key endpoint alone does not provide a stable, authenticated key-version lifecycle or a historical trust policy. The actuator contract therefore remains blocked on explicit issuer-key lifecycle design.

### 13.3 V2 receipt proposal (not implemented)

Use a new schema identifier, for example `VERISIGIL-EXECUTION-AUTHORITY-RECEIPT-2.0`, with a signed claim set containing at minimum:

- `issuer`: stable issuer identifier.
- `issuer_kid`: immutable key identifier derived from the exact public key (for example, full SHA-256 fingerprint of the 32-byte Ed25519 public key).
- `issuer_alg`: exactly `Ed25519` for this profile.
- `commitment_id`, `org_id`, `agent_id`, `key_id`, `delegation_id`.
- `audience`: the exact actuator/service identity selected and authorized at evaluation time, not supplied later as an unsigned consume-time override.
- `action`, `action_digest`, and a versioned `action_schema` / canonical-envelope identifier.
- `decision`: exactly `AUTHORIZED`.
- `issued_at` and `expires_at` as UTC RFC 3339 timestamps with explicit offset / UTC normalization.
- `consumed_at` and a unique `receipt_id`.
- `actuator_invoked`: remains `false`; actuator outcome evidence is a separate artifact.

V2 signing bytes should be defined independently of V1, preferably as a domain-separated message such as:

```
UTF8("VERISIGIL-EXECUTION-AUTHORITY-RECEIPT-2.0\0")
|| RFC8785(claims)
```

The exact byte profile, UTF-8 handling, duplicate-key rejection, number constraints, timestamp grammar and signature encoding must be normative and covered by cross-language test vectors before implementation. V2 must use a dedicated, explicitly configured signing-key ring with one active private key and retained verify-only public keys. Each key has an immutable `kid`, activation time, retirement time and verification-retention policy. Rotation must not invalidate previously issued receipts during their supported verification lifetime. The active `kid` must be signed inside the claim set; a verifier must resolve it only against a trusted configured issuer key set, never a caller-provided public key.

Do not assume the existing `SIGN_SECRET`-derived key can be safely repurposed as this key ring. Preserve V1 signing and verification during a compatibility period; V1 receipts remain distinguishable and must not be silently upgraded or treated as V2.

### 13.4 Audience must be fixed before commitment creation

The current `AuthorityEvaluate` request has no audience field, and the current commitment record / atomic consume RPC contract does not bind a protected actuator identity. Adding `audience` only to the consume request or outer actuator request would permit an unsigned routing choice.

For V2, audience must be supplied to evaluation, validated against an allow-listed actuator registry, included in the signed decision and canonical V2 action envelope, persisted with the commitment, and rechecked by the atomic consume operation. The V2 consume receipt must copy the committed audience from the database row. A database migration and versioned atomic RPC change are therefore required; application-only validation is insufficient.

### 13.5 Expiry must be explicit and must not extend authority

The current pending commitment has an `expires_at` stored in the database and included in the signed evaluation decision. The current consumed receipt claims do not include that expiry. V2 must carry a signed expiry that is no later than the original authority commitment expiry. Consumption after expiry must fail atomically, and an actuator must reject a receipt after its signed expiry.

This deliberately means a commitment consumed close to expiry may have little or no time left for actuator dispatch. Do not silently extend validity at the actuator. If a use case needs a separate post-consume execution window, it requires a separately approved policy and a cryptographically bound authorization rule; it cannot be inferred or added as an unsigned grace period.

### 13.6 Additional source-level blockers before implementation

- The current consume handler reads the commitment, checks action digest and agent proof, re-evaluates identity, constructs a receipt, and then calls the atomic consume RPC. The atomic RPC is the durable consume linearization point; V2 audience and expiry checks must be enforced inside that same atomic database operation, not only in the preceding application reads.
- The receipt currently uses `org_id` as the tenant claim. V2 may retain this field for compatibility but should define a single canonical tenant-claim name and semantics.
- The current receipt's `key_id` is the agent's public-key fingerprint, not the VeriSigil issuer signing-key identifier. V2 must keep agent `key_id` and issuer `issuer_kid` distinct and unambiguous.
- Current receipt retrieval verifies the signature using the same process-local core key. A multi-key verifier must validate historical receipts using the issuer key identified by `issuer_kid`, including after active-key rotation.

## 14. Revised implementation gates

1. Resolve and document the actual deployed signing-key source and public-key identity; compare the public key exposed by staging with the expected configuration without exposing secrets.
2. Specify and test V1 cross-language verification vectors from real synthetic receipts.
3. Approve the V2 issuer key-ring configuration, key publication/trust distribution, rotation overlap and retirement rules.
4. Freeze the V2 claim schema, RFC 8785/domain-separated signature bytes, timestamp grammar, audience registry and action-schema version.
5. Add an additive database migration and a versioned atomic consume RPC that binds audience and expiry to the commitment.
6. Add compatibility tests proving V1 receipts and existing clients remain unchanged.
7. Only then implement a staging-only V2 receipt issuer and independent actuator verifier.
8. Run the 22 actuator acceptance scenarios and retain raw evidence before considering any production adapter.

**New explicit blocker:** Do not build the actuator verifier against an assumed issuer key or an assumed signature canonicalization. The source review proves that the V1 signer is a single-key Ed25519 implementation with Python JSON canonicalization, while the action digest separately uses RFC 8785. V2 must be a distinct, versioned protocol.
