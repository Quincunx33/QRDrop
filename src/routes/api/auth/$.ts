import { createFileRoute } from "@tanstack/react-router";
import { auth, authConfigured } from "@/lib/auth/server";
import { gateIdentityEnabled } from "@/lib/auth/gate-identity.server";

async function handle({ request }: { request: Request }) {
  const url = new URL(request.url);
  // When auth is explicitly disabled and gate identity is off, answer get-session
  // cleanly with null rather than initializing a database adapter unnecessarily.
  if (!authConfigured && !gateIdentityEnabled() && url.pathname.endsWith("/get-session")) {
    return new Response(JSON.stringify(null), {
      status: 200,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
      },
    });
  }
  return auth.handler(request);
}

export const Route = createFileRoute("/api/auth/$")({
  server: {
    handlers: {
      GET: handle,
      POST: handle,
    },
  },
});
