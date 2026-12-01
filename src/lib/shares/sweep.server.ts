import { getSql } from "../db";
import { sweep } from "./shares.server";

let started = false;

/** Long-lived processes sweep every minute. Serverless still sweeps on each request. */
export function ensureSweep(): void {
  if (started || typeof window !== "undefined") return;
  started = true;
  const timer = setInterval(() => {
    getSql()
      .then((sql) => sweep(sql, new Date()))
      .catch(() => undefined);
  }, 60_000);
  timer.unref?.();
}
