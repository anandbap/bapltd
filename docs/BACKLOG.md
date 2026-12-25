# Backlog

Work agreed but not started.

## Production database proxy for PostgreSQL (`bap-dbproxy`)

Status: on hold (2026-12-25). Today's proxy is a prototype inside the control plane module
(`bap-controlplane/cmd/dbproxy`), shown in [DB_LOGIN_DEMO.md](DB_LOGIN_DEMO.md).

**Package and name**
- Its own package, `bap-dbproxy`, with a `bapdbproxy` executable, built and released like the gateway.

**Where it runs**
- Log in to PostgreSQL over verified TLS with the proxy's own credential, not only the local socket, so it
  need not be on the database host.
- PostgreSQL we run ourselves first. Keep the database login replaceable so RDS can follow.
- The database label and the database name are separate, so two environments cannot accept each other's
  certificates.

**Stateless and scaling**
- No stored state: any copy takes any new connection behind a load balancer.
- Query cancel works across copies.
- Reporting does not wait on the control plane's shared authority lock.
- Decide audit durability: confirm each record before the query runs (preferred, grouped), or buffer.

**Before production**
- Record every execution, including reused prepared statements, and its outcome.
- Each proxy has its own credential and can report only its own sessions.
- More than about 500 statements a second must not close sessions.
- From reading the code, not yet tested: after an outage under load, the report backlog can exceed what the
  control plane accepts in one call.
- Health checks, metrics and load tests.

**Checkpoint:** a Spring Boot app with no database password that reads normally, renews its certificate
under a live connection pool, loses access when the rule is removed, and has every query in the audit. It
needs a helper that fetches and renews the certificate.

**Later:** RDS, MySQL and other databases. Each database protocol needs its own adapter.
