SHELL := /bin/bash
COMPOSE_FILE := deploy/docker-compose.yml

.PHONY: up down doctor seed run test chaos bench lint

up:
	docker compose -f $(COMPOSE_FILE) up -d --wait

down:
	docker compose -f $(COMPOSE_FILE) down -v

doctor:
	python3 scripts/check_env.py

seed:
	python3 scripts/seed_ztna_policies.py

lint:
	python3 -m py_compile ztna/broker.py ztna/server.py scripts/check_env.py scripts/seed_ztna_policies.py audit/chain.py tests/test_ztna.py

run:
	AWS_ENDPOINT_URL=http://localhost:4566 \
	OPA_URL=http://localhost:8181 \
	ZTNA_AUDIT_BUCKET=ztna-vpn-replacement-audit \
	WEBHOOK_HMAC_SECRET=local-dev-ztna-secret \
	uvicorn ztna.server:app --host 0.0.0.0 --port 8080

test:
	python3 -m unittest discover -s tests -p "test_*.py" -v

chaos:
	python3 -m unittest tests/test_ztna.py -k test_chaos_stale_token_rejected_after_takeover -v

bench:
	python3 -m unittest tests/test_ztna.py -k test_bench_lease_and_audit -v
