import json
import os
from pathlib import Path
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from audit.chain import TamperEvidentAuditChain
from ztna.broker import SessionLeaseStore, ZtnaAccessBroker

SEED_SESSIONS = [
    ("dev-alice", "internal-k8s-api", "198.51.100.42", "seed-broker-1"),
    ("sre-bob", "db-bastion-proxy", "198.51.100.43", "seed-broker-1"),
    ("eng-claire", "corp-git-relay", "198.51.100.44", "seed-broker-1"),
]


def seed_sessions(
    broker: ZtnaAccessBroker,
    lease_store: SessionLeaseStore,
    now_utc: float = 1764267000.0,
) -> list[dict]:
    seeded = []
    for idx, (principal, service, ip, holder) in enumerate(SEED_SESSIONS, start=1):
        key = f"{principal}:{service}"
        lease = lease_store.acquire(session_key=key, holder_id=holder, now_utc=now_utc + idx)
        grant = broker.authorize_session(
            principal=principal,
            target_service=service,
            source_ip=ip,
            fencing_token=lease.fencing_token,
            now_utc=now_utc + idx,
        )
        seeded.append({
            "principal": grant.principal,
            "target_service": grant.target_service,
            "s3_key": grant.s3_key,
            "audit_hash": grant.audit_hash,
        })
    return seeded


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    env_file = root / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if s and not s.startswith("#") and "=" in s:
                k, v = s.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip())

    chain = TamperEvidentAuditChain()
    leases = SessionLeaseStore(audit_chain=chain, ttl_sec=60.0)
    broker = ZtnaAccessBroker(
        lease_store=leases,
        region=os.getenv("AWS_REGION", "us-east-1"),
        endpoint_url=os.getenv("AWS_ENDPOINT_URL", "http://localhost:4566"),
        bucket=os.getenv("ZTNA_AUDIT_BUCKET", "ztna-vpn-replacement-audit"),
    )
    rows = seed_sessions(broker, leases)
    print(json.dumps({"seeded_count": len(rows), "chain_valid": chain.verify()[0], "sessions": rows}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
