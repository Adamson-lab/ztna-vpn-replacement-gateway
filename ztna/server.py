from datetime import datetime, timezone
import json
import os
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request
import httpx

from audit.chain import TamperEvidentAuditChain
from ztna.broker import (
    SessionLeaseConflict,
    SessionLeaseStore,
    StaleSessionToken,
    ZtnaAccessBroker,
    verify_ztna_request,
)

app = FastAPI(title="ztna-vpn-replacement-gateway", version="0.1.0")

AUDIT = TamperEvidentAuditChain()
LEASES = SessionLeaseStore(audit_chain=AUDIT, ttl_sec=25.0)


def _check_opa(opa_url: str, opa_input: dict[str, Any]) -> tuple[bool, str]:
    base = opa_url.rstrip("/")
    with httpx.Client(timeout=3.0) as client:
        r1 = client.post(f"{base}/v1/data/ztna/session", json={"input": opa_input})
        r1.raise_for_status()
        d1 = r1.json().get("result") or {}
        if not d1.get("allow", False):
            return False, d1.get("reason", "denied by ZTNA session policy")

        r2 = client.post(f"{base}/v1/data/ztna/window", json={"input": opa_input})
        r2.raise_for_status()
        d2 = r2.json().get("result") or {}
        if not d2.get("allow", False):
            return False, d2.get("reason", "denied by access window policy")

        return True, d2.get("reason", "allowed")


@app.get("/healthz")
def healthz() -> dict[str, Any]:
    ok, msg = AUDIT.verify()
    return {
        "status": "ok" if ok else "degraded",
        "audit_status": msg,
        "utc_time": datetime.now(timezone.utc).isoformat(),
        "state": LEASES.snapshot(),
    }


@app.post("/v1/ztna/sessions")
async def request_ztna_session(
    request: Request,
    x_signature_256: str | None = Header(default=None, alias="X-Signature-256"),
    x_timestamp: str | None = Header(default=None, alias="X-Timestamp"),
) -> dict[str, Any]:
    raw_body = await request.body()
    secret = os.getenv("WEBHOOK_HMAC_SECRET", "local-dev-ztna-secret")
    valid, reason = verify_ztna_request(secret, x_signature_256, x_timestamp, raw_body)
    if not valid:
        raise HTTPException(status_code=401, detail={"error": reason})

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=400, detail={"error": "malformed json payload"})

    principal = str(payload.get("principal", "dev-alice"))
    target_service = str(payload.get("target_service", "internal-k8s-api"))
    source_ip = str(payload.get("source_ip", "198.51.100.42"))
    holder_id = str(payload.get("holder_id", "broker-node-1"))
    role = str(payload.get("identity_role", "platform-eng"))
    device_compliant = bool(payload.get("device_compliant", True))
    mfa_verified = bool(payload.get("mfa_verified", True))
    breakglass = payload.get("breakglass") or {}
    grace_mins = int(breakglass.get("extra_minutes", 0)) if breakglass.get("active") else 0
    now_utc = datetime.now(timezone.utc)

    opa_url = os.getenv("OPA_URL", "http://localhost:8181")
    try:
        allowed, policy_reason = _check_opa(
            opa_url,
            {
                "principal": principal,
                "target_service": target_service,
                "identity_role": role,
                "device_compliant": device_compliant,
                "mfa_verified": mfa_verified,
                "utc_hour": now_utc.hour,
                "breakglass": breakglass,
            },
        )
    except Exception as exc:
        raise HTTPException(status_code=502, detail={"error": f"opa check failed: {exc}"})

    if not allowed:
        raise HTTPException(status_code=403, detail={"error": policy_reason})

    session_key = f"{principal}:{target_service}"
    try:
        lease = LEASES.acquire(
            session_key=session_key,
            holder_id=holder_id,
            now_utc=now_utc.timestamp(),
            grace_extension_sec=grace_mins * 60.0,
        )
    except SessionLeaseConflict as exc:
        raise HTTPException(status_code=409, detail={"error": str(exc)})

    broker = ZtnaAccessBroker(
        lease_store=LEASES,
        region=os.getenv("AWS_REGION", "us-east-1"),
        endpoint_url=os.getenv("AWS_ENDPOINT_URL", "http://localhost:4566"),
        bucket=os.getenv("ZTNA_AUDIT_BUCKET", "ztna-vpn-replacement-audit"),
    )
    try:
        grant = broker.authorize_session(
            principal=principal,
            target_service=target_service,
            source_ip=source_ip,
            fencing_token=lease.fencing_token,
            now_utc=now_utc.timestamp(),
        )
    except StaleSessionToken as exc:
        raise HTTPException(status_code=409, detail={"error": str(exc)})
    except Exception as exc:
        raise HTTPException(status_code=502, detail={"error": f"session grant failed: {exc}"})

    chain_ok, _ = AUDIT.verify()
    return {
        "status": "granted",
        "policy_reason": policy_reason,
        "fencing_token": lease.fencing_token,
        "audit_chain_valid": chain_ok,
        "session": {
            "principal": grant.principal,
            "target_service": grant.target_service,
            "source_ip": grant.source_ip,
            "s3_bucket": grant.s3_bucket,
            "s3_key": grant.s3_key,
            "audit_hash": grant.audit_hash,
        },
    }
