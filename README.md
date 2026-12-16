# pg-rls-redteam-starter

A **new standalone FOSS demonstration released in December 2026**. This repository is not prior product history and is independent of all private SisoLabs repositories.

A minimal PostgreSQL 16 example of forced Row-Level Security (RLS), a `NOBYPASSRLS` application role, and an adversarial Vitest harness for cross-tenant IDOR and privilege-escalation checks.

## Run

Requires Docker, Node.js 20+, and npm.

```sh
docker compose up -d --wait
cp .env.example .env
npm install
npm test
```

The tests connect as the database bootstrap user only to `SET ROLE app_runtime`; application queries are executed as the constrained role. Do not use a superuser or table-owner connection in production application code.

## Security model

- `app_runtime` is `NOLOGIN NOBYPASSRLS`; deployments should grant login only to a separate credential-bearing login role with `IN ROLE app_runtime`, and must keep it `NOBYPASSRLS`.
- The tenant context is transaction-local (`set_config(..., true)`) and must be set by trusted server-side middleware after authentication. Never accept tenant IDs as authorization claims directly from an untrusted request.
- RLS is both enabled and forced. The policy checks `tenant_id` against the transaction-local setting.
- This starter does not provide authentication, connection-pool middleware, migration lifecycle management, or a complete production threat model.

## Red-team checks

The test harness verifies that tenant A cannot read or modify tenant B's rows, an unset tenant context returns no rows, and the constrained role cannot elevate to a BYPASSRLS role or disable row security to access other tenants.

Use an isolated disposable database only. Do not point the harness at production.
