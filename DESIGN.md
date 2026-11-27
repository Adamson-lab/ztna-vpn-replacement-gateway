# Design Notes: Zero-Trust Network Access Replacing VPN

This service separates per-session lease tracking and SHA-256 hash-chained auditing (`ztna/broker.py`, `ztna/server.py`, `audit/chain.py`) from service-scoped session grants and AWS EC2/S3 recording (`ZtnaAccessBroker`) with Open Policy Agent (OPA) posture and window checks.

## Trust-Boundary and Network Enclave Topology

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

## Session Authorization and Failure Sequence

```mermaid
sequenceDiagram
    autonumber
    participant C as ZTNA Client
    participant S as FastAPI Server :8080
    participant O as OPA :8181
    participant L as SessionLeaseStore
    participant B as ZtnaAccessBroker

    C->>S: POST /v1/ztna/sessions
    S->>S: verify_ztna_request
    alt Invalid HMAC or stale timestamp
        S-->>C: 401 Unauthorized
    else Signature valid
        par Posture and window checks
            S->>O: POST /v1/data/ztna/session
            S->>O: POST /v1/data/ztna/window
        end
        alt Policy denied
            S-->>C: 403 Forbidden
        else Policy allowed
            critical Lease acquisition
                S->>L: acquire(session_key, holder_id)
            option Active conflict
                S-->>C: 409 Conflict
            end
            S->>B: authorize_session(fencing_token)
            alt Stale or expired token
                B-->>S: StaleSessionToken
                S-->>C: 409 Conflict
            else Valid token
                B-->>S: SessionGrant
                S-->>C: 200 OK
            end
        end
    end
```

## Session Lease State Machine

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Active: acquire() increments fencing_token
    note right of Active: Token checked before EC2 security-group lookup and S3 write
    Active --> Active: same holder re-acquires or extends grace
    Active --> Expired: expires_at_utc reached
    Expired --> Active: new holder acquires higher fencing_token
    Active --> [*]
```

## Trade-Offs and Limitations

Session lease expirations and UTC change windows use UTC epoch timestamps so Daylight Saving Time changes do not shift access cutoffs. Off-window privileged requests allow up to a 15-minute grace extension with a valid incident ID. AWS calls retry transient errors up to 4 times with per-retry delay capped at `2.0s`.

Limitations: `SessionLeaseStore` and `TamperEvidentAuditChain` live in single-process memory rather than a shared database, and `describe_security_groups` reads the initial page without `NextToken` pagination.
