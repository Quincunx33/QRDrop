import { createFileRoute } from "@tanstack/react-router";
import { getSql } from "@/lib/db";
import { handleShareRequest } from "@/lib/shares/shares.server";
import { ensureSweep } from "@/lib/shares/sweep.server";

async function handle({ request }: { request: Request }) {
  ensureSweep();
  return handleShareRequest(request, await getSql());
}

export const Route = createFileRoute("/api/shares/$token/assets/$seq")({
  server: { handlers: { GET: handle } },
});
