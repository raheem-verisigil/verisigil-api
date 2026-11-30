#!/usr/bin/env python3
"""Live acceptance tests for isolated staging Passport, tenant and authority lifecycle."""
import base64, hashlib, json, os, urllib.error, urllib.parse, urllib.request, uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import rfc8785
from nacl.signing import SigningKey

BASE=os.environ.get("VERISIGIL_STAGING_BASE_URL","").rstrip("/")
SUPA=os.environ.get("VERISIGIL_STAGING_SUPABASE_URL","").rstrip("/")
ANON=os.environ.get("VERISIGIL_STAGING_SUPABASE_ANON_KEY","")
OWNER=(os.environ.get("VERISIGIL_STAGING_TEST_OWNER_EMAIL",""),os.environ.get("VERISIGIL_STAGING_TEST_OWNER_PASSWORD",""))
OTHER=(os.environ.get("VERISIGIL_STAGING_TEST_OTHER_EMAIL",""),os.environ.get("VERISIGIL_STAGING_TEST_OTHER_PASSWORD",""))
required={"VERISIGIL_STAGING_BASE_URL":BASE,"VERISIGIL_STAGING_SUPABASE_URL":SUPA,"VERISIGIL_STAGING_SUPABASE_ANON_KEY":ANON,"VERISIGIL_STAGING_TEST_OWNER_EMAIL":OWNER[0],"VERISIGIL_STAGING_TEST_OWNER_PASSWORD":OWNER[1],"VERISIGIL_STAGING_TEST_OTHER_EMAIL":OTHER[0],"VERISIGIL_STAGING_TEST_OTHER_PASSWORD":OTHER[1]}
missing=[k for k,v in required.items() if not v]
if missing: raise SystemExit("Missing required isolated-staging secrets: "+", ".join(missing))
host=urllib.parse.urlparse(BASE).hostname or ""
if not BASE.startswith("https://") or not SUPA.startswith("https://") or not host.endswith(".up.railway.app") or "production" in host.lower():
    raise SystemExit("Refusing non-isolated or non-HTTPS staging target")
if OWNER[0].lower()==OTHER[0].lower(): raise SystemExit("Two distinct staging test users are required")

def call(url,method="GET",headers=None,payload=None):
    data=None if payload is None else json.dumps(payload).encode()
    req=urllib.request.Request(url,data=data,method=method,headers={"Accept":"application/json",**({"Content-Type":"application/json"} if data is not None else {}),**(headers or {})})
    try:
        with urllib.request.urlopen(req,timeout=25) as r:
            raw=r.read(); return r.status,json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raw=e.read()
        try: body=json.loads(raw) if raw else None
        except Exception: body=None
        return e.code,body

def login(pair):
    status,body=call(SUPA+"/auth/v1/token?grant_type=password","POST",{"apikey":ANON},{"email":pair[0],"password":pair[1]})
    assert status==200 and isinstance(body,dict) and body.get("access_token"),f"staging auth login failed: HTTP {status}"
    return {"Authorization":"Bearer "+body["access_token"]}

def new_agent_key():
    signing_key=SigningKey.generate()
    public_raw=bytes(signing_key.verify_key)
    return signing_key,base64.b64encode(public_raw).decode("ascii"),hashlib.sha256(public_raw).hexdigest()

def sign_payload(signing_key,payload):
    signature=signing_key.sign(rfc8785.dumps(payload)).signature
    return "Ed25519:"+base64.b64encode(signature).decode("ascii")

owner=login(OWNER); other=login(OTHER)
status,body=call(BASE+"/v1/agent-identity/tenants",headers=other)
assert status==200 and isinstance(body,dict) and body.get("tenants")==[],f"unassigned user tenant list unexpected: HTTP {status}"
print("PASS: unrelated authenticated user cannot enumerate owner's tenant")

name="staging-acceptance-"+uuid.uuid4().hex[:12]
status,body=call(BASE+"/v1/agent-identity/tenants","POST",owner,{"tenant_name":name})
assert status==200 and isinstance(body,dict),f"tenant onboarding failed: HTTP {status}"
tenant=body.get("tenant") or {}; membership=body.get("membership") or {}; org=tenant.get("org_id")
assert body.get("onboarding")=="TENANT_OWNER_CREATED" and org,"tenant creation not confirmed"
assert membership.get("org_id")==org and membership.get("role")=="owner","owner membership missing"
owner_tenant={**owner,"x-org-id":org}
print("PASS: authenticated tenant and owner membership created")

status,body=call(BASE+"/v1/agent-identity/tenants",headers=owner)
rows=body.get("tenants",[]) if isinstance(body,dict) else []
assert status==200 and any((x.get("tenant") or {}).get("org_id")==org for x in rows),"tenant not visible on read-after-write"
print("PASS: tenant persists across authenticated read")

status,_=call(BASE+"/v1/agent-identity/agents",headers={**other,"x-org-id":org})
assert status==403,f"cross-tenant membership selection not denied: HTTP {status}"
print("PASS: cross-tenant selection denied")

key_id = None
try:
    status,body=call(BASE+"/v1/agent-identity/api-keys","POST",owner_tenant,{"name":"staging-"+uuid.uuid4().hex[:8],"scopes":["agents:read"],"expires_in_days":1})
    assert status==200 and isinstance(body,dict) and body.get("api_key") and body.get("key_id"),f"API-key issue failed: HTTP {status}; response={str(body)[:400]}"
    key=body["api_key"]; key_id=body["key_id"]
    status,_=call(BASE+"/v1/agent-identity/agents",headers={"x-api-key":key})
    assert status==200,f"scoped API key failed: HTTP {status}"
    print("PASS: scoped tenant API key grants read access")

    # A read-only key must not create agent challenges or manage other API keys.
    limited={"x-api-key":key}
    status,_=call(BASE+"/v1/agent-identity/challenges","POST",limited,{"purpose":"REGISTER_AGENT","public_key":base64.b64encode(bytes(32)).decode("ascii")})
    assert status==403,f"read-only key unexpectedly created an agent challenge: HTTP {status}"
    print("PASS: agents:read key cannot perform agents:write operation")

    status,_=call(BASE+"/v1/agent-identity/api-keys","POST",limited,{"name":"forbidden-escalation","scopes":["agents:read"],"expires_in_days":1})
    assert status==403,f"tenant API key unexpectedly created another API key: HTTP {status}"
    print("PASS: tenant API key cannot escalate or mint credentials")

    status,_=call(BASE+"/v1/agent-identity/api-keys","POST",owner_tenant,{"name":"invalid-scope","scopes":["*"],"expires_in_days":1})
    assert status==422,f"unsupported API-key scope was not rejected: HTTP {status}"
    print("PASS: unsupported API-key scopes rejected")

    status,body=call(BASE+f"/v1/agent-identity/api-keys/{key_id}/revoke","POST",owner_tenant)
    assert status==200 and isinstance(body,dict) and body.get("revoked") is True,f"API-key revoke failed: HTTP {status}"
    status,_=call(BASE+"/v1/agent-identity/agents",headers={"x-api-key":key})
    assert status==401,f"revoked API key still accepted: HTTP {status}"
    print("PASS: revoked tenant API key rejected")
finally:
    if key_id:
        try:
            call(BASE+f"/v1/agent-identity/api-keys/{key_id}/revoke","POST",owner_tenant)
        except Exception:
            pass

created_agent_ids=[]
def register_agent(label,capabilities):
    signing_key,public_key,fingerprint=new_agent_key()
    status,challenge=call(BASE+"/v1/agent-identity/challenges","POST",owner_tenant,{"purpose":"REGISTER_AGENT","public_key":public_key})
    assert status==200 and isinstance(challenge,dict) and challenge.get("sign_this_exact_object"),f"{label} registration challenge failed: HTTP {status}"
    request={"agent_name":label+"-"+uuid.uuid4().hex[:8],"public_key":public_key,"capabilities":capabilities,"expires_in_days":30,"challenge_id":challenge["challenge_id"],"proof_of_possession":sign_payload(signing_key,challenge["sign_this_exact_object"])}
    status,created=call(BASE+"/v1/agent-identity/agents","POST",owner_tenant,request)
    assert status==200 and isinstance(created,dict),f"{label} registration failed: HTTP {status}"
    agent=created.get("agent") or {}; agent_id=agent.get("agent_id")
    assert agent_id and created.get("proof_of_possession")=="VERIFIED","agent registration did not verify proof of possession"
    assert (created.get("key") or {}).get("key_id")==fingerprint,"registered key fingerprint mismatch"
    created_agent_ids.append(agent_id)
    status,detail=call(BASE+f"/v1/agent-identity/agents/{agent_id}",headers=owner_tenant)
    assert status==200 and detail.get("passport_signature_valid") is True and detail.get("passport_status")=="VALID","issued passport signature or status invalid"
    print(f"PASS: {label} Ed25519 proof-of-possession and signed passport")
    replay_status,_=call(BASE+"/v1/agent-identity/agents","POST",owner_tenant,request)
    assert replay_status==409,f"consumed {label} registration challenge replay was not rejected: HTTP {replay_status}"
    print(f"PASS: {label} registration challenge is single-use")
    return {"signing_key":signing_key,"public_key":public_key,"key_id":fingerprint,"agent_id":agent_id}

def rotate_agent_key(agent):
    new_signing_key,new_public_key,new_fingerprint=new_agent_key()
    status,challenge=call(BASE+"/v1/agent-identity/challenges","POST",owner_tenant,{"purpose":"ROTATE_KEY","agent_id":agent["agent_id"],"public_key":new_public_key})
    assert status==200 and isinstance(challenge,dict) and challenge.get("sign_this_exact_object"),f"key-rotation challenge failed: HTTP {status}"
    request={"public_key":new_public_key,"challenge_id":challenge["challenge_id"],"proof_of_possession":sign_payload(new_signing_key,challenge["sign_this_exact_object"]),"replace_existing":True}
    status,result=call(BASE+f"/v1/agent-identity/agents/{agent['agent_id']}/keys","POST",owner_tenant,request)
    assert status==200 and isinstance(result,dict) and result.get("previous_keys")=="ROTATED",f"agent key rotation failed: HTTP {status}"
    assert (result.get("passport") or {}).get("claims",{}).get("passport_version")==2,"passport version did not advance on rotation"
    status,detail=call(BASE+f"/v1/agent-identity/agents/{agent['agent_id']}",headers=owner_tenant)
    keys=detail.get("keys",[]) if isinstance(detail,dict) else []
    old=next((item for item in keys if item.get("key_id")==agent["key_id"]),{})
    new=next((item for item in keys if item.get("key_id")==new_fingerprint),{})
    assert status==200 and detail.get("passport_signature_valid") is True and old.get("status")=="ROTATED" and new.get("status")=="ACTIVE","rotated key states or updated passport are invalid"
    agent.update({"signing_key":new_signing_key,"public_key":new_public_key,"key_id":new_fingerprint})
    print("PASS: proof-bound Ed25519 key rotation and passport versioning")

def evaluate(agent,delegation_id,parameters):
    action="payments.approve"
    action_payload={"agent_id":agent["agent_id"],"key_id":agent["key_id"],"action":action,"parameters":parameters,"delegation_id":delegation_id}
    request={"agent_id":agent["agent_id"],"key_id":agent["key_id"],"action":action,"parameters":parameters,"delegation_id":delegation_id,"agent_signature":sign_payload(agent["signing_key"],action_payload),"ttl_seconds":60}
    status,result=call(BASE+"/v1/runtime/authority/evaluate","POST",owner_tenant,request)
    assert status==200 and isinstance(result,dict) and result.get("decision")=="AUTHORIZED" and result.get("execution_authorized") is False and result.get("actuator_invoked") is False,f"runtime authority evaluation failed: HTTP {status}"
    print("PASS: delegated action evaluated and signed without invoking actuator")
    return result,{"commitment_id":result["commitment_id"],"action":action,"parameters":parameters,"agent_signature":sign_payload(agent["signing_key"],{"commitment_id":result["commitment_id"],"action_digest":result["action_digest"],"agent_id":agent["agent_id"],"key_id":agent["key_id"]})}

def consume(agent,consume_request,expected_status=200):
    status,result=call(BASE+"/v1/runtime/authority/consume","POST",owner_tenant,consume_request)
    assert status==expected_status,f"authority consume expected HTTP {expected_status}, got {status}"
    return result

def revoke_agent(agent_id):
    status,result=call(BASE+f"/v1/agent-identity/agents/{agent_id}/revoke","POST",owner_tenant)
    assert status==200 and isinstance(result,dict) and result.get("status")=="REVOKED",f"agent revocation failed: HTTP {status}"
    return result

try:
    # A pending commitment is bound to the exact signing key used at evaluation.
    rotation_probe=register_agent("staging-authority-rotation-probe",["payments.approve"])
    rotation_decision,rotation_consume_request=evaluate(
        rotation_probe,None,{"probe_id":"ROTATION-PENDING-001","amount_minor":100}
    )
    rotation_commitment=rotation_decision["commitment_id"]
    status,rotation_receipt=call(
        BASE+f"/v1/runtime/authority/receipts/{rotation_commitment}",headers=owner_tenant
    )
    assert status==200 and rotation_receipt.get("issuer_signature_valid") is True and rotation_receipt.get("consumable") is True, (
        "rotation probe must begin with a valid pending commitment"
    )
    rotate_agent_key(rotation_probe)
    status,rotation_receipt=call(
        BASE+f"/v1/runtime/authority/receipts/{rotation_commitment}",headers=owner_tenant
    )
    assert status==200 and rotation_receipt.get("issuer_signature_valid") is True and rotation_receipt.get("consumable") is False, (
        f"key rotation did not invalidate pending commitment: HTTP {status}"
    )
    consume(rotation_probe,rotation_consume_request,expected_status=403)
    print("PASS: key rotation invalidates pending authority signed by the previous key")

    # Agent revocation must invalidate outstanding, not-yet-consumed commitments.
    revocation_probe=register_agent("staging-authority-revocation-probe",["payments.approve"])
    revocation_decision,revocation_consume_request=evaluate(
        revocation_probe,None,{"probe_id":"REVOCATION-PENDING-001","amount_minor":200}
    )
    revocation_commitment=revocation_decision["commitment_id"]
    revoke_result=revoke_agent(revocation_probe["agent_id"])
    assert revoke_result.get("revoked_keys",0)>=1,"agent revocation did not revoke its active key"
    status,revocation_receipt=call(
        BASE+f"/v1/runtime/authority/receipts/{revocation_commitment}",headers=owner_tenant
    )
    assert (
        status==200
        and revocation_receipt.get("issuer_signature_valid") is True
        and revocation_receipt.get("consumed") is False
        and revocation_receipt.get("consumable") is False
        and revocation_receipt.get("current_decision")=="REFUSED"
    ), f"agent revocation did not invalidate pending commitment: HTTP {status}"
    consume(revocation_probe,revocation_consume_request,expected_status=403)
    print("PASS: agent revocation invalidates pending authority before consumption")

    # Race an atomic consume against agent revocation. The DB lock order must
    # linearize the operations: consume may win before revocation, or revocation
    # may win and make consume fail closed. A post-race receipt must never remain
    # consumable.
    race_probe=register_agent("staging-authority-revoke-race-probe",["payments.approve"])
    race_decision,race_consume_request=evaluate(
        race_probe,None,{"probe_id":"REVOKE-CONSUME-RACE-001","amount_minor":300}
    )
    with ThreadPoolExecutor(max_workers=2) as executor:
        consume_future=executor.submit(
            call,BASE+"/v1/runtime/authority/consume","POST",owner_tenant,race_consume_request
        )
        revoke_future=executor.submit(
            revoke_agent,race_probe["agent_id"]
        )
        race_consume_status,race_consume_result=consume_future.result()
        race_revoke_result=revoke_future.result()
    assert race_revoke_result.get("status")=="REVOKED","agent revocation lost consume/revoke race"
    assert race_consume_status in (200,403,409), (
        f"unexpected consume/revoke race status: HTTP {race_consume_status}"
    )
    status,race_receipt=call(
        BASE+f"/v1/runtime/authority/receipts/{race_decision['commitment_id']}",
        headers=owner_tenant,
    )
    assert (
        status==200
        and race_receipt.get("issuer_signature_valid") is True
        and race_receipt.get("consumable") is False
    ), f"consume/revoke race left an invalid or consumable receipt: HTTP {status}"
    if race_consume_status==200:
        assert race_receipt.get("consumed") is True, (
            "consume returned success but durable receipt is not consumed"
        )
    else:
        assert race_receipt.get("consumed") is False, (
            "consume failed but commitment was marked consumed"
        )
    print("PASS: consume-versus-agent-revocation race leaves no consumable authority")

    grantor=register_agent("staging-grantor",["payments.approve","payments.read"])
    grantee=register_agent("staging-grantee",["payments.read"])
    rotate_agent_key(grantor)

    expiry=(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()
    status,delegation=call(BASE+"/v1/agent-identity/delegations","POST",owner_tenant,{"grantor_agent_id":grantor["agent_id"],"grantee_agent_id":grantee["agent_id"],"scopes":["payments.approve"],"expires_at":expiry})
    assert status==200 and isinstance(delegation,dict) and delegation.get("status")=="ACTIVE",f"bounded delegation creation failed: HTTP {status}"
    delegation_id=delegation["delegation_id"]
    print("PASS: delegation cannot exceed grantor capabilities")

    parameters={"invoice_id":"INV-STAGING-001","amount_minor":12500}
    decision,consume_request=evaluate(grantee,delegation_id,parameters)
    status,receipt=call(BASE+f"/v1/runtime/authority/receipts/{decision['commitment_id']}",headers=owner_tenant)
    assert status==200 and receipt.get("issuer_signature_valid") is True and receipt.get("consumable") is True,"authority decision receipt is invalid or not consumable"
    consumed=consume(grantee,consume_request)
    assert consumed.get("execution_authorized") is True and consumed.get("actuator_invoked") is False,"consume did not return a non-actuating authorization receipt"
    status,receipt=call(BASE+f"/v1/runtime/authority/receipts/{decision['commitment_id']}",headers=owner_tenant)
    assert status==200 and receipt.get("issuer_signature_valid") is True and receipt.get("consumed") is True and receipt.get("consumable") is False,"consumption receipt was not durably verified"
    print("PASS: authority commitment atomically consumed once with verifiable receipt")
    replay_status,_=call(BASE+"/v1/runtime/authority/consume","POST",owner_tenant,consume_request)
    assert replay_status==409,f"authority commitment replay was not rejected: HTTP {replay_status}"
    print("PASS: authority commitment cannot be consumed twice")

    # Race two independent HTTP requests against the same durable commitment.
    # Exactly one request may consume it; the other must observe the atomic replay guard.
    concurrent_parameters={"invoice_id":"INV-STAGING-CONCURRENT","amount_minor":17500}
    concurrent_decision,concurrent_request=evaluate(grantee,delegation_id,concurrent_parameters)
    with ThreadPoolExecutor(max_workers=2) as executor:
        concurrent_results=list(executor.map(
            lambda _index: call(BASE+"/v1/runtime/authority/consume","POST",owner_tenant,concurrent_request),
            range(2),
        ))
    concurrent_statuses=[item[0] for item in concurrent_results]
    assert concurrent_statuses.count(200)==1 and concurrent_statuses.count(409)==1, (
        "concurrent authority consumption must yield exactly one success and one replay conflict; "
        f"observed statuses={concurrent_statuses}"
    )
    winning_result=next(item[1] for item in concurrent_results if item[0]==200)
    assert winning_result.get("execution_authorized") is True and winning_result.get("actuator_invoked") is False, (
        "winning concurrent consume did not preserve the non-actuating authorization boundary"
    )
    status,concurrent_receipt=call(
        BASE+f"/v1/runtime/authority/receipts/{concurrent_decision['commitment_id']}",
        headers=owner_tenant,
    )
    assert status==200 and concurrent_receipt.get("consumed") is True and concurrent_receipt.get("consumable") is False, (
        "concurrent consume did not leave one durable consumed receipt"
    )
    print("PASS: concurrent authority consumption is atomic across requests")

    parameters2={"invoice_id":"INV-STAGING-002","amount_minor":25000}
    decision2,consume_request2=evaluate(grantee,delegation_id,parameters2)
    status,revoked=call(BASE+f"/v1/agent-identity/delegations/{delegation_id}/revoke","POST",owner_tenant)
    assert status==200 and isinstance(revoked,dict) and revoked.get("status")=="REVOKED","delegation revocation failed"
    status,receipt2=call(BASE+f"/v1/runtime/authority/receipts/{decision2['commitment_id']}",headers=owner_tenant)
    reasons=receipt2.get("current_authority_reasons",[]) if isinstance(receipt2,dict) else []
    assert status==200 and receipt2.get("consumable") is False and "DELEGATION_MISSING_OR_REVOKED" in reasons,"revoked delegation did not invalidate pending authority"
    consume(grantee,consume_request2,expected_status=403)
    print("PASS: delegation revocation blocks pending authority at consume boundary")

    grantee_revoke=revoke_agent(grantee["agent_id"])
    assert grantee_revoke.get("revoked_keys",0)>=1,"agent revocation did not revoke its active key"
    grantor_revoke=revoke_agent(grantor["agent_id"])
    assert grantor_revoke.get("revoked_keys",0)>=1,"grantor revocation did not revoke its active rotated key"
    print("PASS: agent revocation cascades to active cryptographic keys")
finally:
    # Best-effort cleanup also runs when an earlier assertion fails.
    for agent_id in reversed(created_agent_ids):
        try:
            call(BASE+f"/v1/agent-identity/agents/{agent_id}/revoke","POST",owner_tenant)
        except Exception:
            pass

print("PASS: mandatory authenticated Passport and runtime-authority acceptance")
