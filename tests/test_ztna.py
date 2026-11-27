import os
import sys
import time
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from audit.chain import TamperEvidentAuditChain
from scripts.check_env import run_preflight
from scripts.seed_ztna_policies import seed_sessions
from ztna.broker import (
    SessionLeaseConflict,
    SessionLeaseStore,
    StaleSessionToken,
    ZtnaAccessBroker,
    sign_ztna_request,
    verify_ztna_request,
)


class TestZtnaVpnReplacement(unittest.TestCase):
    def setUp(self) -> None:
        self.chain = TamperEvidentAuditChain()
        self.leases = SessionLeaseStore(audit_chain=self.chain, ttl_sec=25.0)
        self.fake_ec2 = MagicMock()
        self.fake_ec2.describe_security_groups.return_value = {"SecurityGroups": []}
        self.fake_s3 = MagicMock()
        self.broker = ZtnaAccessBroker(
            lease_store=self.leases,
            region="us-east-1",
            endpoint_url=None,
            bucket="test-ztna-bucket",
            ec2_client=self.fake_ec2,
            s3_client=self.fake_s3,
        )

    def test_grant_session_and_verify_audit_chain(self) -> None:
        t0 = 1764267000.0
        lease = self.leases.acquire("dev-alice:internal-k8s-api", "broker-node-1", now_utc=t0, grace_extension_sec=600.0)
        grant = self.broker.authorize_session(
            principal="dev-alice",
            target_service="internal-k8s-api",
            source_ip="198.51.100.42",
            fencing_token=lease.fencing_token,
            now_utc=t0 + 1,
        )
        self.assertEqual(grant.fencing_token, 1)
        ok, msg = self.chain.verify()
        self.assertTrue(ok, msg)
        self.fake_s3.put_object.assert_called_once()

    def test_seed_and_session_lease_conflict(self) -> None:
        seeded = seed_sessions(self.broker, self.leases, now_utc=1764267000.0)
        self.assertEqual(len(seeded), 3)
        ok, _ = self.chain.verify()
        self.assertTrue(ok)

        with self.assertRaises(SessionLeaseConflict):
            self.leases.acquire("dev-alice:internal-k8s-api", "broker-node-2", now_utc=1764267002.0)

    def test_chaos_stale_token_rejected_after_takeover(self) -> None:
        t0 = 1764267000.0
        old = self.leases.acquire("sre-bob:db-bastion-proxy", "broker-node-1", now_utc=t0)
        # Broker-node-1 stalls past lease expiry and broker-node-2 takes over with a higher token.
        fresh = self.leases.acquire("sre-bob:db-bastion-proxy", "broker-node-2", now_utc=t0 + 30)
        self.assertGreater(fresh.fencing_token, old.fencing_token)

        with self.assertRaises(StaleSessionToken):
            self.broker.authorize_session(
                principal="sre-bob",
                target_service="db-bastion-proxy",
                source_ip="198.51.100.43",
                fencing_token=old.fencing_token,
                now_utc=t0 + 31,
            )

    def test_hmac_and_preflight_no_live(self) -> None:
        secret = "ztna-secret"
        body = b'{"principal":"dev-alice","target_service":"internal-k8s-api"}'
        now = 1764267000
        sig = sign_ztna_request(secret, now, body)
        ok, _ = verify_ztna_request(secret, sig, str(now), body, now_unix=now)
        self.assertTrue(ok)
        self.assertEqual(run_preflight(check_live=False), 0)

    def test_bench_lease_and_audit(self) -> None:
        chain = TamperEvidentAuditChain()
        mgr = SessionLeaseStore(audit_chain=chain, ttl_sec=30.0)
        base = 1764267000.0
        iters = 2000
        t0 = time.perf_counter()
        for i in range(iters):
            key = f"user-{i % 8}:internal-k8s-api"
            lease = mgr.acquire(key, f"b-{i % 3}", now_utc=base + (i * 35.0))
            self.assertTrue(mgr.validate_token(key, lease.fencing_token, now_utc=base + (i * 35.0)))
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        ok, _ = chain.verify()
        self.assertTrue(ok)
        print(f"BENCH lease+validate+chain ({iters} ops): {elapsed_ms:.2f} ms ({(elapsed_ms / iters) * 1000:.2f} us/op)")


if __name__ == "__main__":
    unittest.main()
