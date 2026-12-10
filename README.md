# PropertySphere

PropertySphere is a responsive property and rental operations workspace with individual account registration, sign-in, per-user workspaces, and CRUD workflows for properties, tenants, brokers, applications, leases, payments, maintenance, inquiries and document registers.

## Run locally

- Node.js 20 or newer
- `npm install`
- `npm start`
- Open `http://localhost:3713`

Without `DATABASE_URL`, the server uses an in-memory store intended only for local UI/API checks. For persistence, set `DATABASE_URL` and `DB_SCHEMA=propertiesphere`.

## Render deployment

The repository includes `render.yaml`. It provisions a new `propertiesphere-web` service, a new `propertiesphere-postgres` database, and a new `propertiesphere-redis` Key Value instance in Singapore. Database tables are isolated in the dedicated `propertiesphere` schema. Redis session keys use the `propertiesphere:` prefix. The Blueprint is configured to create new resources, not adopt existing ones.

1. Connect this repository to Render Blueprints and review the `render.yaml` plan.
2. Ensure the plan lists only the three new PropertySphere resources.
3. Approve the plan. Render injects the database and Redis connection strings and generates a session secret.
4. Wait for the web service deploy and verify `/api/health`.

## Security and scope

Passwords are stored as salted scrypt hashes. Sessions are persisted in PostgreSQL and optionally mirrored in Redis, using an HTTP-only SameSite cookie. New deployments start without sample users or property records. Use HTTPS and unique passwords. This is an MVP, not a fully audited production system; add rate limiting, account recovery, MFA, monitoring, automated database backups and formal security review before handling real tenant identity documents or payment credentials.


## Render free-tier deployment (shared infrastructure, isolated namespace)
The Render Blueprint creates only one new free web service. It does not create, update, or delete any database or Redis resource. Set `DATABASE_URL` and `REDIS_URL` as manual environment variables on the new PropertySphere service, copying the existing InsureCore service's values from Render. Set `DB_SCHEMA=propertiesphere` and `REDIS_KEY_PREFIX=propertiesphere:`. The app creates/uses only tables inside the `propertiesphere` PostgreSQL schema and Redis keys beginning with `propertiesphere:`. It does not read or write InsureCore tables or unprefixed keys. In production, startup fails closed if either datastore URL is missing, preventing accidental in-memory/ephemeral operation.

Both apps share the same underlying free-tier infrastructure, so they share its resource limits and availability. Keep the schema and Redis prefix unchanged. Do not change InsureCore's environment variables or database settings.
