# Production Deployment & Scaling Guide (2,000+ Workstations)

This document captures the infrastructure sizing, traffic math, and engineering prerequisites required to run `bap-controlplane` for an enterprise fleet of **~2,000 developer laptops**.

> **Current status:** Single-server SQLite durability (`bap-controlplane/internal/api/durability.go`) is suitable for pilot deployments (~20–100 laptops). `auditStore.events` is now memory-bounded in RAM (default `10,000` events via `BAP_AUDIT_MEM_LIMIT`, backed by indexed SQLite `authority_audit` queries). The remaining multi-replica/PostgreSQL changes below should be scheduled before onboarding a 2,000-seat production fleet.

---

## 1. Traffic & Storage Math (2,000 Laptops)

Based on the default `bap-edge` worker intervals in [ARCHITECTURE.md](../ARCHITECTURE.md):

| Channel | Current Interval | Fleet Rate (2,000 laptops) | Notes |
|---|---|---|---|
| Policy sync (`POST /api/v1/policy/sync`) | 3s | ~667 req/s | Signed Ed25519 bundle + nonce proof |
| Heartbeats, `/health`, revocations | 4s | ~1,500 req/s | 3 requests per 4s tick per daemon |
| Audit check-in (`POST /api/v1/audit/sync/hello`) | 30s | ~67 req/s | Manifest + C5 binary attestation |
| Audit ingest (`POST /api/v1/audit/ingest`) | Burst / 5s spool | ~100–300 req/s | Assuming 20–30% active coding at peak (~10–40M events/month) |
| **Total baseline** | — | **~2,300–2,500 req/s** | ~10–40 GB/month of retained audit data |

---

## 2. Recommended Infrastructure (2,000 Laptops)

| Tier | Recommended Spec | Purpose |
|---|---|---|
| **Control Plane App** | **2–3 stateless replicas**, **4 vCPU / 4–8 GB RAM** each behind an L7 Load Balancer (AWS ALB, GCP Cloud LB, or Render Pro) | Horizontal scaling, HA, and zero-downtime deploys. |
| **Database** | **Managed PostgreSQL 16** (RDS / Aurora / Cloud SQL / Render Managed Postgres): **4 vCPU / 16 GB RAM**, Primary + 1 Standby (Multi-AZ), **300–500 GB NVMe/gp3 SSD** (3,000–6,000 IOPS) | Row-level concurrency + durable storage. Use **PgBouncer / RDS Proxy** for connection pooling (100–200 pooled connections). |
| **Audit Retention** | **Monthly time-partitioned** `audit_events` table + cold export to S3/GCS | Keeps active indexes small and archival/retention cheap. |
| **Cache (Optional)** | **Managed Redis** (1–2 GB) | Offloads 4s heartbeats, revocation lists, and signed policy bundles from Postgres. |
| **Estimated Cost** | **~$350–$700/month** (or **~$150–$250/month** after tuning polling intervals below) | Standard managed cloud pricing. |

---

## 3. Engineering Prerequisites Before 2K-Seat Rollout

1. **Completed — Bounded `auditStore.events` in RAM (`bap-controlplane/internal/audit/store.go`):**
   - In-memory audit retention is capped at `DefaultMaxInMemory` (`10,000`, configurable via `BAP_AUDIT_MEM_LIMIT`).
   - Committed events beyond the window are evicted from RAM while remaining deduplicated, queryable via indexed `authority_audit(session_id, sequence)`, and chain-verifiable from SQLite.
2. **Replace single-node SQLite checkpoint (`durability.go`) with PostgreSQL:**
   - Currently `serveDurably()` serializes every `/api/` request behind `d.mu.Lock()` and rewrites the full `authority_checkpoint` JSON blob on each request.
   - Move `registry`, `sessions`, `policy`, `tokens`, `grants`, and `authority_audit` to normal Postgres row-level transactions so multiple `bap-controlplane` replicas can serve traffic concurrently.
3. **Relax edge polling intervals with jitter (5–8× traffic reduction):**
   - Increasing policy sync from `3s` → `15–30s` (with jitter, or SSE/long-poll for urgent kill-switch push) and heartbeats from `4s` → `15–30s` drops idle fleet traffic from ~2,500 req/s to ~350 req/s.
   - At ~350 req/s, 2,000 laptops run comfortably on **2 × 2-vCPU app servers + a 2-vCPU / 8 GB Postgres**.
4. **Never use ephemeral storage in production:**
   - Remove `BAP_EPHEMERAL_AUTHORITY=acknowledged` and never run production on Render Free Tier or unmounted container disks.
   - A wiped DB on a 2,000-laptop fleet resets `server_epoch` and triggers a thundering herd of 2,000 simultaneous recovery-archive replays plus re-enrollment failures (`login_required`).
   - Pin stable secrets (`BAP_SECRET_KEY`, `BAP_POLICY_SIGNING_SEED`, `BAP_WORKLOAD_ISSUER_KEY`, `BAP_ADMIN_TOKEN`) in a secret manager across deploys.
