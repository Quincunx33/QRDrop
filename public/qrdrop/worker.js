import { loadCore } from "./core-client.js";

self.onmessage = async (event) => {
  const msg = event.data;
  if (!msg || msg.type !== "frame") return;
  try {
    const core = await loadCore();
    const t0 = performance.now();
    const payloads = core.decodeGray(new Uint8Array(msg.gray), msg.width, msg.height);
    self.postMessage({
      type: "codes",
      id: msg.id,
      ms: performance.now() - t0,
      payloads,
    });
  } catch (err) {
    self.postMessage({ type: "error", id: msg.id, message: err instanceof Error ? err.message : "decode failed" });
  }
};
