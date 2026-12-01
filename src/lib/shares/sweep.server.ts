import { getSql } from "../db";
import { sweep } from "./shares.server";

let started = false;

/** Long-lived processes sweep every minute. Serverless still sweeps on each request. */
export function ensureSweep(): void {
  if (started || typeof window !== "undefined") return;
  // Cloudflare isolates are request-driven; each share operation already runs
  // its own sweep, so do not create an unreliable background interval there.
  if (process.env.QRDROP_CLOUDFLARE_RUNTIME === "true") return;
  started = true;
  const timer = setInterval(() => {
    getSql()
      .then((sql) => sweep(sql, new Date()))
      .catch(() => undefined);
  }, 60_000);
  timer.unref?.();
}
