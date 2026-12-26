# ApprovalFlow

[![Build](https://github.com/bookofraj/approvalflow/actions/workflows/build.yml/badge.svg)](https://github.com/bookofraj/approvalflow/actions/workflows/build.yml)

An expense-approval system built as Spring Boot microservices. Employees submit expenses, their manager approves or rejects them, and finance pays the approved ones. Admins manage users and roles.

The project focuses on three things: **authentication** (JWT access tokens with rotating refresh tokens), **authorization** (role-based permissions plus ownership checks) and **concurrency safety** (two people acting on the same expense or token at the same moment).

**Built with:** Java 21, Spring Boot 4.1, Spring Cloud Gateway, Eureka, Spring Security, Spring Data JPA, PostgreSQL 17, Redis 7, Flyway, Testcontainers and Docker Compose.

## Architecture

```mermaid
flowchart LR
    client([Client]) -->|":8080"| gateway[api-gateway]
    gateway -->|"/api/auth, /api/admin"| auth[auth-service]
    gateway -->|"/api/expenses"| expense[expense-service]
    auth --> authdb[(auth_db)]
    expense --> expensedb[(expense_db)]
    auth -->|blacklists tokens| redis[(Redis)]
    gateway -->|checks blacklist, counts requests| redis
    gateway -.->|fetches public keys| auth
    expense -.->|fetches public keys| auth
    gateway -.->|finds services| eureka[discovery-server]
    auth -.->|registers| eureka
    expense -.->|registers| eureka
```

| Module | Port | Purpose |
|---|---|---|
| `api-gateway` | 8080 | The only public entry point: routing, token check, rate limiting |
| `discovery-server` | 8761 | Eureka registry |
| `auth-service` | 8081 | Users, roles, login, refresh, logout |
| `expense-service` | 8082 | Expenses and the approval workflow |
| `common-security` | none | Library for issuing and verifying access tokens |

expense-service calls auth-service only for the public keys that verify access tokens. The token itself carries everything else it needs to know about the caller: id, manager and permissions.

### Expense workflow

```mermaid
stateDiagram-v2
    [*] --> SUBMITTED: employee submits
    SUBMITTED --> APPROVED: manager approves
    SUBMITTED --> REJECTED: manager rejects
    SUBMITTED --> CANCELLED: employee cancels
    APPROVED --> PAID: finance pays
```

Any other change returns 409, and every change is recorded in the expense's history.

## Quick start

You need Docker with Compose. The first build downloads all dependencies, so it takes a few minutes.

```bash
docker compose up --build -d --wait
```

The API is then at http://localhost:8080 and the Eureka dashboard at http://localhost:8761. If the first requests return 503, wait a few seconds: the gateway is still finding the services.

If port 5432 or 6379 is already in use, choose others: `POSTGRES_PORT=5433 REDIS_PORT=6380 docker compose up --build -d --wait`.

`docker compose down` stops everything. Add `-v` to delete the data too.

> [!WARNING]
> The database password and demo users are public development defaults. Anywhere other than your own machine, set `DB_PASSWORD` and `SEED_DEMO_DATA=false`, for example in a `.env` file, and [set a signing key](#signing-keys).

### Demo users

They all have the password `Password@123`.

| Email | Roles | Can |
|---|---|---|
| alice@approvalflow.dev, bob@approvalflow.dev | EMPLOYEE | Submit, view and cancel their own expenses |
| manager@approvalflow.dev | MANAGER, EMPLOYEE | Approve or reject the expenses of Alice and Bob |
| finance@approvalflow.dev | FINANCE, EMPLOYEE | View all expenses and pay approved ones |
| admin@approvalflow.dev | ADMIN | Manage users and view all expenses |

## Walkthrough

These commands need `curl` and `jq`. Run them in order in one shell.

**Log in** as three users:

```bash
API=http://localhost:8080/api

login() {
  curl -s $API/auth/login -H 'Content-Type: application/json' \
    -d "{\"email\":\"$1@approvalflow.dev\",\"password\":\"Password@123\"}"
}

SESSION=$(login alice)
ALICE=$(jq -r .accessToken <<< "$SESSION")
REFRESH=$(jq -r .refreshToken <<< "$SESSION")
MANAGER=$(login manager | jq -r .accessToken)
FINANCE=$(login finance | jq -r .accessToken)
```

**Submit** an expense as Alice:

```bash
ID=$(curl -s $API/expenses -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' \
  -d '{"title":"Train to Pune","amount":125.50}' | jq .id)
```

**Approve** it. Alice can't approve her own expense (403), the manager can (200), and nobody can approve it twice (409):

```bash
curl -i -X POST $API/expenses/$ID/approve -H "Authorization: Bearer $ALICE"
curl -i -X POST $API/expenses/$ID/approve -H "Authorization: Bearer $MANAGER"
curl -i -X POST $API/expenses/$ID/approve -H "Authorization: Bearer $MANAGER"
```

**Pay** it (200), then look at its history:

```bash
curl -i -X POST $API/expenses/$ID/pay -H "Authorization: Bearer $FINANCE"
curl -s $API/expenses/$ID/history -H "Authorization: Bearer $ALICE" | jq
```

**Log out** (204). The access token stops working immediately, although it hasn't expired (401), and so does the refresh token (401):

```bash
curl -i -X POST $API/auth/logout -H "Authorization: Bearer $ALICE" \
  -H 'Content-Type: application/json' -d "{\"refreshToken\":\"$REFRESH\"}"
curl -i $API/expenses/mine -H "Authorization: Bearer $ALICE"
curl -i $API/auth/refresh -H 'Content-Type: application/json' \
  -d "{\"refreshToken\":\"$REFRESH\"}"
```

**Guess passwords**. The first attempts get a 401, then the gateway answers 429:

```bash
for i in {1..15}; do
  curl -s -o /dev/null -w '%{http_code} ' $API/auth/login -H 'Content-Type: application/json' \
    -d '{"email":"alice@approvalflow.dev","password":"wrong"}'
done
```

## Signing keys

Without configuration, auth-service generates a new key at every start. Access tokens from before a restart then stop working, but refresh tokens don't, so clients recover by refreshing. To keep the key, and to run several instances of auth-service, create one and set it:

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out jwt-key.pem
export JWT_PRIVATE_KEY="$(cat jwt-key.pem)"
```

To replace it, create a new key the same way and publish the old public key next to it, so existing tokens stay valid. Remove it again after 15 minutes, when they have all expired:

```bash
export JWT_PREVIOUS_PUBLIC_KEY="$(openssl pkey -in old-jwt-key.pem -pubout)"
```

## API

Errors are [RFC 7807](https://www.rfc-editor.org/rfc/rfc7807) problem details. Lists take `page` (from 0) and `size` (up to 100).

| Endpoint | Who |
|---|---|
| `POST /api/auth/login`, `POST /api/auth/refresh` | Everyone |
| `POST /api/auth/logout`, `POST /api/auth/logout-all`, `GET /api/auth/me` | Any logged-in user |
| `GET /api/admin/users`, `GET /api/admin/users/{id}` | `USER_READ` |
| `POST /api/admin/users`, `PUT /api/admin/users/{id}/roles`, `/manager`, `/enabled` | `USER_MANAGE` |
| `POST /api/expenses` | `EXPENSE_CREATE`, and has a manager |
| `GET /api/expenses/mine` | `EXPENSE_VIEW_OWN` |
| `GET /api/expenses/team` | `EXPENSE_VIEW_TEAM` |
| `GET /api/expenses?status=` | `EXPENSE_VIEW_ALL` |
| `GET /api/expenses/{id}`, `GET /api/expenses/{id}/history` | The owner, their manager, or `EXPENSE_VIEW_ALL` |
| `POST /api/expenses/{id}/approve`, `/reject` | `EXPENSE_APPROVE`, and is the expense's manager |
| `POST /api/expenses/{id}/pay` | `EXPENSE_PAY`, and isn't the owner |
| `POST /api/expenses/{id}/cancel` | The owner |

## Design decisions

**Short access tokens, rotating refresh tokens.** Access tokens last 15 minutes and are verified without a database query. Refresh tokens last 7 days, work once, and are stored only as SHA-256 hashes. If a used one is presented again it may have been stolen, so every token descended from that login is revoked.

**Only auth-service can issue tokens.** It signs them with a private RSA key (RS256) and publishes the public key as a JSON Web Key Set at `/.well-known/jwks.json`. A compromised expense-service could therefore not forge an admin's token, as it could with a shared secret. Each token names its key, so keys can be replaced without logging anyone out.

**Caching the public keys.** The gateway and expense-service fetch them again every 5 minutes, or when a token names an unknown one. Those early fetches are at least 10 seconds apart, so made-up key ids can't flood auth-service. If it is down, the cached keys stay in use.

**Locking the user's row during a refresh.** Locking only the presented token isn't enough: revoking a login's tokens could miss a new one that a simultaneous refresh is still inserting. Login, refresh, logout and disabling a user therefore all lock the user first.

**A blacklist for logout.** A JWT stays valid until it expires, so logout puts its id in Redis for its remaining lifetime. If Redis is down, the gateway refuses requests with a token (503) instead of risking letting a revoked one through.

**Optimistic locking for expenses.** Two people rarely act on one expense at the same moment, so nobody waits for a lock. A version column makes the slower of two simultaneous changes fail with 409, and its history row is rolled back with it.

**Permissions, not roles, in code.** Endpoints check `EXPENSE_APPROVE`, not `MANAGER`, so what a role may do is data that can change without touching the code. Ownership rules, such as "only this expense's manager", are checked on top.

**Tokens are checked twice.** The gateway verifies each token, and so does each service, so a request that somehow bypasses the gateway still needs a valid one.

**Login doesn't reveal which emails exist.** An unknown email gets the same message as a wrong password, and still costs a BCrypt comparison so the response takes as long.

## Known limitations

- Changes to a user's roles or manager, and disabling them, reach their existing access tokens only when those expire, after 15 minutes at most.
- `logout-all` revokes every refresh token, but only the access token it was called with. Other devices keep access until their access token expires.
- An expense stays with the manager it was submitted to, even if the employee is reassigned.
- Login attempts are limited per IP address as seen by the gateway, so clients behind one proxy or NAT share a limit. Under Docker Compose, every client can appear as the Docker network's own address.
- Services fetch the public keys over plain HTTP, so the network between them has to be trusted.

## Development

`./mvnw clean verify` builds everything and runs the tests. It needs JDK 21, and Docker for Testcontainers: without Docker, the integration tests are skipped.

To run the apps from an IDE, start the infrastructure with `docker compose up -d postgres redis`. Then start `discovery-server`, `auth-service`, `expense-service` and `api-gateway`; their defaults already match. Allow about 90 seconds for them to find each other, because Eureka refreshes more slowly outside Compose.
