# Demo: database access without passwords

An agent reads one customer's record from PostgreSQL using a certificate that BAP issues for a few
minutes. There is no password to leak. The agent connects through the BAP database proxy, which can
close the session at any moment and records every statement. You type every command yourself, with
`psql` as the database client. Everything runs on your laptop.

```
agent (psql) --certificate--> BAP proxy --local socket--> PostgreSQL
                                  |
                                  +--> BAP: may this session stay open? what did it run?
```

**Who decides what**

| Question | Decided by | Where |
|---|---|---|
| May this type of agent use the role `finance_reader`? | BAP | Admin screen, Agent grant rules |
| Is the session still allowed right now? | BAP, asked by the proxy every 2 seconds | Same rules, and revocation |
| What can `finance_reader` see? | PostgreSQL | Row-level security and column grants |
| What did the agent run? | The proxy records it in BAP | Audit trail |

## Before you start

- Docker Desktop is running and has the `postgres:18` image.
- Python with the `cryptography` package, and Go.
- Two terminals, both in the repository folder.

## Terminal 1: start the lab

```powershell
python scripts/db_demo.py lab
```

Wait for `Ready`. It prints the Admin screen address and a token for this run. Leave it running.
Everything below is typed in **terminal 2**.

## 1. A password from a wiki page does not work

At the proxy:

```powershell
docker exec -it bap-db-lab psql "host=localhost port=6432 dbname=bankdb user=finance_reader password=Summer2026! sslmode=require"
```

Result: `certificate required`. And straight at the database:

```powershell
docker exec -it bap-db-lab psql "host=localhost port=5432 dbname=bankdb user=finance_reader password=Summer2026! sslmode=disable"
```

Result: `pg_hba.conf rejects connection`. PostgreSQL accepts no network login at all.

## 2. This is the data

```powershell
docker exec -u postgres -it bap-db-lab psql -d bankdb -c "SELECT * FROM accounts"
```

Three customers, with balances and (made-up) national IDs. This is the database administrator on the
server's own console. It is not a network login: whoever controls the server can always read its data.

## 3. The agent asks, and no rule allows it

```powershell
python scripts/db_demo.py agent finance-agent
```

Result: `403 ... agent type "finance-agent" is not allowed`.

## 4. The administrator allows it

Open the Admin screen, go to **Admin & approvals**, then **Agent grant rules**, and add:

| Agent type | Action | Resource |
|---|---|---|
| `finance-agent` | `db.connect` | `postgres://bankdb/finance_reader` |

Keep enforcement on. Or do the same from the terminal:

```powershell
python scripts/db_demo.py allow finance-agent
```

## 5. The agent gets a certificate and reads

```powershell
python scripts/db_demo.py agent finance-agent
```

Show what it was given: a name (the role), an expiry a few minutes away, and which agent it is.

```powershell
docker exec -it bap-db-lab openssl x509 -in /demo/finance-agent.crt -noout -subject -enddate -ext subjectAltName
```

Connect as the agent (through the proxy, port 6432):

```powershell
docker exec -it bap-db-lab psql service=finance-agent
```

A session closes when its certificate expires (five minutes by default). If yours closes while you are
talking, ask for a new certificate and connect again.

## 6. It gets that one record and nothing more

Type these inside `psql`:

```sql
SELECT customer, balance FROM accounts;                      -- alice, and only alice
SELECT customer, balance FROM accounts WHERE customer='bob'; -- 0 rows
SELECT national_id FROM accounts;                            -- permission denied
UPDATE accounts SET balance = 0;                             -- permission denied
SELECT * FROM accounts;                                      -- permission denied: * includes national_id
CREATE TEMP TABLE t (x int);                                 -- permission denied
\q
```

The limit is ordinary PostgreSQL, set up once by the database owner (the demo also removes default
permissions such as temporary tables):

```sql
GRANT SELECT (customer, balance) ON accounts TO finance_reader;
ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;
CREATE POLICY one_customer ON accounts FOR SELECT TO finance_reader USING (customer = 'alice');
```

## 7. The certificate opens nothing else

Another role:

```powershell
docker exec -it bap-db-lab psql "service=finance-agent user=postgres"
```

Another database:

```powershell
docker exec -it bap-db-lab psql "service=finance-agent dbname=postgres"
```

Around the proxy:

```powershell
docker exec -it bap-db-lab psql "service=finance-agent port=5432 sslmode=disable"
```

All three are refused.

## 8. Another agent is refused

```powershell
python scripts/db_demo.py agent marketing-agent
```

## 9. Take the rule away while the agent is connected

This is the moment to show. Connect and leave `psql` open:

```powershell
docker exec -it bap-db-lab psql service=finance-agent
```

Now remove the rule on the Admin screen, or in a third terminal:

```powershell
python scripts/db_demo.py deny finance-agent
```

Within a few seconds the session is closed. Run any query in the open `psql`:

```sql
SELECT customer, balance FROM accounts;
```

Result: `FATAL: BAP: access withdrawn: no grant rule allows agent type "finance-agent" ...`.
Connecting again with the same certificate is refused too, although it has not expired.

## 10. What BAP recorded

```powershell
python scripts/db_demo.py audit
```

Each connection, each statement, and each refusal, against the agent instance from the certificate.

## Finish

Press `Ctrl+C` in terminal 1. The database and control plane are removed.

If a lab was left behind (for example the terminal was closed), remove it:

```powershell
docker rm -f -v bap-db-lab
```

## What this demo does not show

- Whoever copies the certificate **and** its private key can connect while the rule stands and the
  certificate has not expired.
- The proxy records the first 4 KB of each statement (and marks a longer one), not parameter values or results. A prepared statement is recorded
  when it is prepared, not each time it runs.
- If the proxy cannot reach BAP, it accepts no new connections and closes open ones within about 20
  seconds. BAP is therefore needed for the database to be usable, and the proxy is a second thing to keep
  running.
- `Ctrl+C` cannot cancel a running query through the proxy.
- Heavy queries can still load the database. The role is limited to three connections.
- Agents declare their own type. The rules stop an agent from exceeding its role by mistake, not code
  that deliberately registers as an allowed type.
- The row limit is fixed in the database. BAP does not choose a different record per request.
- The proxy talks to the control plane over plain HTTP here, and the container is set up for a demo. Use
  HTTPS and your own `pg_hba.conf` on a real server.

For the whole story in one run, without typing: `python scripts/db_demo.py --pause`.
