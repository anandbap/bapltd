# Demo: database access without passwords

An agent reads one customer's record from PostgreSQL using a certificate that BAP issues for a few
minutes. There is no password to leak. You type every command yourself, with `psql` as the database
client. Everything runs on your laptop.

**Who decides what**

| Question | Decided by | Where |
|---|---|---|
| May this type of agent log in as the role `finance_reader`? | BAP | Admin screen, Agent grant rules |
| What can `finance_reader` see? | PostgreSQL | Row-level security and column grants |
| How long does the login last? | BAP | Certificate lifetime |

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

```powershell
docker exec -it bap-db-lab psql "host=localhost dbname=bankdb user=finance_reader password=Summer2026! sslmode=require"
```

Result: `connection requires a valid client certificate`. PostgreSQL does not ask for passwords at all.

## 2. This is the data

```powershell
docker exec -it bap-db-lab psql -U postgres -d bankdb -c "SELECT * FROM accounts"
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

Show what it was given: a name (the role) and an expiry a few minutes away.

```powershell
docker exec -it bap-db-lab openssl x509 -in /demo/finance-agent.crt -noout -subject -enddate
```

Connect as the agent:

```powershell
docker exec -it bap-db-lab psql service=finance-agent
```

## 6. It gets that one record and nothing more

Type these inside `psql`:

```sql
SELECT customer, balance FROM accounts;                      -- alice, and only alice
SELECT customer, balance FROM accounts WHERE customer='bob'; -- 0 rows
SELECT national_id FROM accounts;                            -- permission denied
UPDATE accounts SET balance = 0;                             -- permission denied
SELECT * FROM accounts;                                      -- permission denied: * includes national_id
\q
```

The limit is ordinary PostgreSQL, set up once by the database owner:

```sql
GRANT SELECT (customer, balance) ON accounts TO finance_reader;
ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;
CREATE POLICY one_customer ON accounts FOR SELECT TO finance_reader USING (customer = 'alice');
```

## 7. The certificate opens nothing else

```powershell
docker exec -it bap-db-lab psql "service=finance-agent user=postgres"
```

Result: `certificate authentication failed`.

## 8. Another agent is refused

```powershell
python scripts/db_demo.py agent marketing-agent
```

## 9. The administrator takes the rule away

Remove it on the Admin screen, or:

```powershell
python scripts/db_demo.py deny finance-agent
```

```powershell
python scripts/db_demo.py agent finance-agent
```

The new request is refused. The certificate from step 5 **still works until it expires**:

```powershell
docker exec -it bap-db-lab psql service=finance-agent -c "SELECT customer, balance FROM accounts"
```

Run that again after the expiry time and it fails with `certificate expired`. To show this without a
long wait, start the lab with `python scripts/db_demo.py lab --ttl 60`.

## Finish

Press `Ctrl+C` in terminal 1. The database and control plane are removed.

If a lab was left behind (for example the terminal was closed), remove it:

```powershell
docker rm -f -v bap-db-lab
```

## What this demo does not show

- A certificate that has been issued cannot be called back, and an open `psql` session stays open.
- Agents declare their own type. The rules stop an agent from exceeding its role by mistake, not code
  that deliberately registers as an allowed type.
- The row limit is fixed in the database. BAP does not choose a different record per request.
- The container is set up for a demo. Do not copy its `pg_hba.conf` to a real server: it trusts local
  logins on the server itself.

For the whole story in one run, without typing: `python scripts/db_demo.py --pause`.
