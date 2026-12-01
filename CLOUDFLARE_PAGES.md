# Cloudflare Pages deployment

QRDrop can be built with Nitro's Cloudflare Pages preset. The normal `npm run build` remains unchanged for the existing Vercel target. Pages output is written to `dist/`; the Pages Functions worker is generated under `dist/_worker.js`.

## Build and preview

```sh
npm ci
npm run build:pages
npm run preview:pages
```

For a local Pages preview, add a `.dev.vars` file at the repository root containing a development `DATABASE_URL`. Do not commit that file. QRDrop's share API stores records and file contents in Postgres; Pages must not use the in-memory PGLite fallback because isolate memory is temporary. `wrangler.jsonc` marks Pages requests, and the database client reads Cloudflare's `HYPERDRIVE` binding at request time.

## Configure Pages and Postgres

In the Cloudflare Pages project, use `npm run build:pages` as the build command and `dist` as the build output directory. Keep `wrangler.jsonc` as the Wrangler configuration source of truth and set any secrets in Cloudflare's secret settings, not in this repository.

For production, create a Cloudflare Hyperdrive configuration for the Postgres database and add its ID to `wrangler.jsonc`:

```jsonc
"hyperdrive": [
  { "binding": "HYPERDRIVE", "id": "<your-hyperdrive-config-id>" }
]
```

The database must be reachable by Hyperdrive and must support the Postgres schema in `migrations/`. The project uses `pg` 8.16.3 or newer. The runtime enables `nodejs_compat` and process environment population for the Postgres driver and runtime variables.

Apply schema migrations before deploying, using a direct database URL from a secure local shell or CI secret:

```sh
DATABASE_URL="$POSTGRES_MIGRATION_URL" npm run db:migrate
```

`npm run build:pages` intentionally skips `db:migrate`; build machines do not receive the Hyperdrive runtime binding, and schema changes should not be applied implicitly by a frontend build. Do not put the migration URL in `wrangler.jsonc` or commit it.

## Current scope

The Pages target covers the existing React Start app and its current QR share API routes. Better Auth files in the repository are not connected to a current `/api/auth` route, so this deployment setup does not claim to provide a production authentication endpoint.
