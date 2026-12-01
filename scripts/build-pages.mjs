#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";
import { mergeAppEnv, readAppEnv } from "./with-app-env.mjs";

const projectRoot = resolve(fileURLToPath(new URL("..", import.meta.url)));
const viteCli = resolve(projectRoot, "node_modules/vite/bin/vite.js");
const env = mergeAppEnv(readAppEnv(projectRoot), {
  ...process.env,
  NITRO_PRESET: "cloudflare_pages",
});

const result = spawnSync(process.execPath, [viteCli, "build"], {
  cwd: projectRoot,
  env,
  stdio: "inherit",
});

if (result.error) throw result.error;
process.exit(result.status ?? 1);
