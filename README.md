# ztna-vpn-replacement-gateway

Built and tested on Python 3.12.

Python FastAPI broker for per-service zero-trust access (`internal-k8s-api`, `corp-git-relay`, `db-bastion-proxy`) without granting broad VPN subnet reachability, backed by monotonic fencing tokens, SHA-256 hash-chained audit records, OPA posture/window policies, and AWS EC2/S3 calls.

```mermaid
flowchart TB
    subgraph ClientZone["Authenticated Client Edge"]
        Client["ZTNA Client"]
    end

    subgraph BrokerZone["Broker Control Plane"]
        API["FastAPI Server :8080"]
        Leases["SessionLeaseStore"]
        Audit["TamperEvidentAuditChain"]
        API --> Leases
        Leases --> Audit
    end

    subgraph PolicyAndCloud["Policy and Cloud Services"]
        OPA["OPA :8181"]
        AWS["LocalStack EC2, S3 & STS :4566"]
    end

    subgraph GrantZone["Session Authorization Plane"]
        Broker["ZtnaAccessBroker"]
    end

    Client -->|"HTTP + HMAC-SHA256 :8080"| API
    API -->|"HTTP REST Rego Eval :8181"| OPA
    API --> Broker
    Broker -->|"validate_token"| Leases
    Broker -->|"boto3 EC2 & S3 :4566"| AWS
```

## Prerequisites

- Python 3.12+
- Docker and Docker Compose
- `curl` and `openssl`

## Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `AWS_REGION` | `us-east-1` | AWS region for EC2, S3, and STS clients |
| `AWS_ENDPOINT_URL` | `http://localhost:4566` | LocalStack or custom AWS endpoint URL |
| `ZTNA_AUDIT_BUCKET` | `ztna-vpn-replacement-audit` | S3 bucket receiving session grant records and preflight probes |
| `OPA_URL` | `http://localhost:8181` | Open Policy Agent base URL |
| `WEBHOOK_HMAC_SECRET` | `local-dev-ztna-secret` | Shared secret for `X-Signature-256` verification |

## Setup Order and Commands

Start LocalStack (`ec2,s3,sts`) and OPA:

```bash
make up
```

Run the live preflight probe (`make doctor`), seed baseline sessions (`make seed`), and start the gateway (`make run`):

```bash
make doctor
make seed
make run
```

Run unit, chaos, and benchmark checks:

```bash
make test
make chaos
make bench
```

Stop containers:

```bash
make down
```

## Sample Request

```bash
BODY='{"principal":"dev-alice","target_service":"internal-k8s-api","source_ip":"198.51.100.42","holder_id":"broker-node-1","identity_role":"platform-eng","device_compliant":true,"mfa_verified":true}'
TS=$(date -u +%s)
SIG="sha256=$(printf '%s.%s' "$TS" "$BODY" | openssl dgst -sha256 -hmac 'local-dev-ztna-secret' | awk '{print $2}')"

curl -s -X POST http://localhost:8080/v1/ztna/sessions   -H "Content-Type: application/json"   -H "X-Timestamp: $TS"   -H "X-Signature-256: $SIG"   -d "$BODY"
```

## Measured Output

From running `python3 -m unittest discover -s tests -p "test_*.py" -v`:

- `Ran 5 tests in 0.064s` (`OK`).
- `BENCH lease+validate+chain (2000 ops): 47.97 ms (23.99 us/op)`.

## Common Errors and Fixes

- `x s3 write/delete probe failed on bucket=...: An error occurred (AccessDenied) when calling the PutObject operation`: the configured credential lacks `s3:PutObject` or `s3:DeleteObject` on `ZTNA_AUDIT_BUCKET`; grant write/delete permissions or verify `AWS_ENDPOINT_URL`.
- `x opa health probe failed at http://localhost:8181`: OPA is not running or still starting; run `make up` and wait for health checks to pass.

## Not Wired Yet

- No external relational or consensus database backing `SessionLeaseStore` or `TamperEvidentAuditChain` across multiple instances.
- No direct WireGuard/mTLS/OIDC token-issuing data-plane proxy or endpoint posture agent daemon; granted sessions are recorded to S3 after EC2 security-group checks.
- No pagination loop over `describe_security_groups` `NextToken`.
