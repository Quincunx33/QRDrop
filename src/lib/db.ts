import { pendingMigrations } from "../../scripts/migration-plan.mjs";

/** Which database backend is active. */
export type DbSource = "neon" | "pglite";

// Read configuration when a request uses the database. Edge runtimes inject
// bindings at request time, so module-scope environment reads are not reliable.
function databaseUrlFromRuntime(): string | undefined {
  const raw = typeof process !== "undefined" ? process.env.DATABASE_URL : undefined;
  return raw && raw.trim() ? raw.trim() : undefined;
}

function isCloudflareRuntime(): boolean {
  return typeof process !== "undefined" && process.env.QRDROP_CLOUDFLARE_RUNTIME === "true";
}

/**
 * Active backend: real Postgres when `DATABASE_URL` (or Cloudflare Hyperdrive)
 * is configured, otherwise local embedded PGLite. Cloudflare must use durable
 * Postgres because isolate memory is not persistent across requests/restarts.
 */

/**
 * Minimal shared SQL surface, satisfied by both Neon and PGLite. Both the
 * tagged-template and `.query()` forms resolve to an array of row objects:
 *
 *   const sql = await getSql();
 *   const rows = await sql`select * from todos where id = ${id}`; // parameterized
 *   const rows2 = await sql.query("select * from todos where id = $1", [id]);
 */
export interface Sql {
  <T = Record<string, unknown>>(strings: TemplateStringsArray, ...values: unknown[]): Promise<T[]>;
  query<T = Record<string, unknown>>(text: string, params?: unknown[]): Promise<T[]>;
  tx?<T>(fn: (txSql: Sql) => Promise<T>): Promise<T>;
}

/**
 * Init state lives on globalThis as promises: dev HMR creates new instances of
 * this module, and two instances racing module-level state would open a second
 * pool or run two concurrent PGLite migration passes (whose duplicate
 * `_migrations` insert rejects — and would get memoized, poisoning every later
 * `getSql()`). A failed init clears its slot so the next call retries.
 */
const globalRef = globalThis as typeof globalThis & {
  __pgSqlPromise__?: Promise<Sql>;
  __pgSqlConnectionString__?: string;
  __pgliteInstance__?: Promise<import("@electric-sql/pglite").PGlite>;
  __pgliteMigrateChain__?: Promise<void>;
};

/**
 * Result-type parity: Postgres sends every value as text plus a type OID — the
 * JS value is the DRIVER's parsing choice, and pg and PGLite disagree (pg:
 * int8 -> string, date -> local-midnight Date; PGLite: int8 -> BigInt, which
 * JSON.stringify rejects, date -> UTC Date). Normalize both so preview and
 * production return identical, JSON-safe shapes:
 *   int8/bigint (incl. count(*)) -> number (past 2^53 loses precision — cast
 *                                   `::text` if you ever need huge integers)
 *   date                         -> 'YYYY-MM-DD' string
 *   interval                     -> Postgres interval text
 * numeric already comes back as a string on both (arbitrary precision).
 */
const OID_INT8 = 20;
const OID_DATE = 1082;
const OID_INTERVAL = 1186;
const identity = (v: string) => v;

type Run = <T>(text: string, params: unknown[]) => Promise<T[]>;

/** Wrap a query runner in the tagged-template + `.query()` `Sql` surface. */
function toSql(
  run: Run,
  txRunner?: <T>(fn: (txSql: Sql) => Promise<T>) => Promise<T>,
): Sql {
  const sql = (async <T = Record<string, unknown>>(
    strings: TemplateStringsArray,
    ...values: unknown[]
  ): Promise<T[]> => {
    // Rebuild with $1, $2, … placeholders so values stay parameterized.
    let text = strings[0];
    for (let i = 0; i < values.length; i += 1) text += `$${i + 1}${strings[i + 1]}`;
    return run<T>(text, values);
  }) as unknown as Sql;
  sql.query = <T = Record<string, unknown>>(text: string, params: unknown[] = []) =>
    run<T>(text, params);
  if (txRunner) sql.tx = txRunner;
  return sql;
}

function createNeonSql(connectionString: string): Promise<Sql> {
  if (globalRef.__pgSqlConnectionString__ !== connectionString) {
    globalRef.__pgSqlConnectionString__ = connectionString;
    globalRef.__pgSqlPromise__ = undefined;
  }
  globalRef.__pgSqlPromise__ ??= (async () => {
    // Regular Postgres driver: node-postgres (`pg`) — works directly with Neon's
    // pooled endpoint. One pool per process; warm serverless instances reuse it.
    const { Pool, types } = await import("pg");
    types.setTypeParser(OID_INT8, Number);
    types.setTypeParser(OID_DATE, identity);
    types.setTypeParser(OID_INTERVAL, identity);
    const pool = new Pool({ connectionString });
    return toSql(
      async <T>(text: string, params: unknown[]) => {
        const res = await pool.query(text, params);
        return res.rows as T[];
      },
      async <T>(fn: (txSql: Sql) => Promise<T>) => {
        const client = await pool.connect();
        try {
          await client.query("begin");
          const txSql = toSql(async <U>(text: string, params: unknown[]) => {
            const res = await client.query(text, params);
            return res.rows as U[];
          });
          const out = await fn(txSql);
          await client.query("commit");
          return out;
        } catch (err) {
          await client.query("rollback").catch(() => undefined);
          throw err;
        } finally {
          client.release();
        }
      },
    );
  })().catch((err) => {
    globalRef.__pgSqlPromise__ = undefined;
    throw err;
  });
  return globalRef.__pgSqlPromise__;
}

async function cloudflareHyperdriveUrl(): Promise<string | undefined> {
  if (!isCloudflareRuntime()) return undefined;
  // Cloudflare exposes service bindings through its Workers runtime module.
  // This must run inside a request, not at module scope.
  // @ts-expect-error `cloudflare:workers` is supplied by Cloudflare's runtime.
  const { env } = await import("cloudflare:workers");
  const binding = (env as { HYPERDRIVE?: { connectionString?: unknown } }).HYPERDRIVE;
  const connectionString = binding?.connectionString;
  return typeof connectionString === "string" && connectionString.trim()
    ? connectionString.trim()
    : undefined;
}

async function createPgliteSql(): Promise<Sql> {
  // Embedded Postgres, imported on demand so it never loads on the Neon path.
  // One in-memory instance per process, shared across HMR module instances, so
  // data survives source edits (it resets on dev-server restart).
  globalRef.__pgliteInstance__ ??= (async () => {
    const { PGlite } = await import("@electric-sql/pglite");
    const pg = new PGlite({
      parsers: {
        [OID_INT8]: Number,
        [OID_DATE]: identity,
        [OID_INTERVAL]: identity,
      },
    });
    await pg.waitReady;
    await pg.exec(
      "create table if not exists _migrations (name text primary key, applied_at timestamptz not null default now())",
    );
    return pg;
  })().catch((err) => {
    globalRef.__pgliteInstance__ = undefined;
    throw err;
  });
  const pg = await globalRef.__pgliteInstance__;

  // Apply migrations/ (the single schema source) so preview matches production.
  // SQL is inlined by the bundler via import.meta.glob (no runtime fs); applied
  // files are tracked in _migrations. The glob does not descend, so the opt-in
  // auth schema under migrations/auth/ stays out. Runs once per module instance
  // — so an HMR reload after adding a migration file applies it live — with
  // passes serialized on a global chain so concurrent callers never
  // double-apply.
  const migrate = async (): Promise<void> => {
    const migrations = import.meta.glob("/migrations/*.sql", {
      query: "?raw",
      import: "default",
      eager: true,
    }) as Record<string, string>;
    const doneRows = await pg.query<{ name: string }>("select name from _migrations");
    const done = doneRows.rows.map((r) => r.name);
    for (const { name, path } of pendingMigrations(Object.keys(migrations), done)) {
      // Apply + record atomically (parity with scripts/migrate.mjs) so a failed
      // statement can't leave a file half-applied but untracked.
      await pg.transaction(async (tx) => {
        await tx.exec(migrations[path]);
        await tx.query("insert into _migrations (name) values ($1)", [name]);
      });
    }
  };
  const pass = (globalRef.__pgliteMigrateChain__ ?? Promise.resolve())
    .catch(() => undefined) // an earlier failed pass must not wedge the chain
    .then(migrate);
  globalRef.__pgliteMigrateChain__ = pass;
  await pass;

  return toSql(
    async <T>(text: string, params: unknown[]) => {
      const result = await pg.query<T>(text, params);
      return result.rows;
    },
    async <T>(fn: (txSql: Sql) => Promise<T>) =>
      pg.transaction(async (tx) => {
        const txSql = toSql(async <U>(text: string, params: unknown[]) => {
          const result = await tx.query<U>(text, params);
          return result.rows;
        });
        return fn(txSql);
      }),
  );
}

let sqlPromise: Promise<Sql> | null = null;

async function createSql(): Promise<Sql> {
  if (typeof window !== "undefined") {
    throw new Error(
      "@/lib/db is server-only — call getSql() from a createServerFn handler " +
        "or a server route loader, never from client code.",
    );
  }
  const connectionString = databaseUrlFromRuntime() ?? (await cloudflareHyperdriveUrl());
  if (connectionString) return createNeonSql(connectionString);
  if (isCloudflareRuntime()) {
    throw new Error(
      "Cloudflare Pages requires a durable Postgres DATABASE_URL secret or a configured HYPERDRIVE binding in wrangler.jsonc (and matching Cloudflare dashboard binding); PGLite isolate memory is non-persistent.",
    );
  }
  return createPgliteSql();
}

/**
 * Get the shared, **server-only** SQL client. Use `DATABASE_URL` or the
 * Cloudflare `HYPERDRIVE` binding; otherwise use local PGLite. Memoized per
 * isolate — safe to call from request handlers.
 *
 * Schema comes from `migrations/*.sql`, auto-applied before the first query on
 * both backends — define tables there, never inline in server functions.
 */
export function getSql(): Promise<Sql> {
  sqlPromise ??= createSql().catch((err) => {
    sqlPromise = null; // don't memoize failures — let the next call retry
    throw err;
  });
  return sqlPromise;
}

/**
 * The shared PGLite instance (local preview only), with `migrations/*.sql` applied.
 * Lets Better Auth persist to the SAME embedded DB as app data in preview (via a
 * Kysely dialect). Throws when `DATABASE_URL` is set (that path uses Neon).
 */
export async function getPglite(): Promise<import("@electric-sql/pglite").PGlite> {
  if (databaseUrlFromRuntime() || isCloudflareRuntime()) {
    throw new Error("getPglite() is only available on the PGLite fallback (no DATABASE_URL)");
  }
  await getSql();
  const pg = await globalRef.__pgliteInstance__;
  if (!pg) throw new Error("PGLite instance failed to initialize");
  return pg;
}

/**
 * Finish local PGLite bootstrap before the server handles traffic.
 *
 * - **PGLite** (preview / no `DATABASE_URL`): open the in-memory DB and apply
 *   `migrations/*.sql`. Idempotent — concurrent callers share one promise.
 * - **Postgres**: no-op (pool is created lazily on first query).
 *
 * Vite `configureServer` awaits this at dev startup.
 */
export function ensureDbReady(): Promise<void> {
  if (databaseUrlFromRuntime() || isCloudflareRuntime()) return Promise.resolve();
  return getSql().then(() => undefined);
}
