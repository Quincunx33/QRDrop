import Fastify from "fastify";

/**
 * Fastify adapter around the same share handler the app server uses.
 * Start only for a self-hosted process. The preview and the published app
 * mount that handler on the app server instead, because that runtime is
 * serverless and already listens for the product.
 */
export async function buildApp(handle) {
  const app = Fastify({ logger: false, bodyLimit: 8 * 1024 * 1024 });
  app.addContentTypeParser("application/octet-stream", { parseAs: "buffer" }, (_req, body, done) => {
    done(null, body);
  });
  app.addContentTypeParser("application/json", { parseAs: "buffer" }, (_req, body, done) => {
    done(null, body);
  });
  app.all("/api/*", async (req, reply) => {
    const url = new URL(req.url, "http://127.0.0.1");
    const headers = new Headers();
    const contentType = req.headers["content-type"];
    if (typeof contentType === "string") headers.set("content-type", contentType);
    const contentLength = req.headers["content-length"];
    if (typeof contentLength === "string") headers.set("content-length", contentLength);
    if (req.ip) headers.set("x-real-ip", req.ip);
    const raw = req.body;
    const body =
      raw && req.method !== "GET" && req.method !== "HEAD"
        ? Buffer.isBuffer(raw)
          ? raw
          : Buffer.from(raw)
        : undefined;
    const res = await handle(new Request(url, { method: req.method, headers, body }));
    reply.code(res.status);
    res.headers.forEach((value, key) => reply.header(key, value));
    reply.send(res.body ?? Buffer.from(await res.arrayBuffer()));
  });
  return app;
}
