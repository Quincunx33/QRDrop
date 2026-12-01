import { useEffect, useRef } from "react";
import { previewPathPrefix } from "@/lib/preview-path-prefix";

type MountFn = (root?: Element | null) => (() => void) | void;

type QrDropWindow = Window & {
  __QRDROP_HOST_MANAGED__?: boolean;
  __QRDROP_MOUNT__?: MountFn;
};

let pendingLoad: Promise<MountFn> | null = null;

function resolveMainModuleUrl(): string {
  const prefix = previewPathPrefix(window.location.hostname, window.location.pathname) ?? "";
  return `${prefix}/qrdrop/main.js?v=2`;
}

function loadModuleScriptOnce(src: string): Promise<MountFn> {
  const win = window as QrDropWindow;
  if (typeof win.__QRDROP_MOUNT__ === "function") {
    return Promise.resolve(win.__QRDROP_MOUNT__);
  }

  return new Promise<MountFn>((resolve, reject) => {
    const script = document.createElement("script");
    script.type = "module";
    script.src = src;
    script.dataset.qrdropMain = "1";

    let settled = false;
    const cleanup = () => {
      script.removeEventListener("load", onLoad);
      script.removeEventListener("error", onError);
      window.removeEventListener("qrdrop:module-ready", onReady);
    };

    const finishSuccess = () => {
      if (settled) return;
      if (typeof win.__QRDROP_MOUNT__ !== "function") return;
      settled = true;
      cleanup();
      resolve(win.__QRDROP_MOUNT__);
    };

    const onReady = () => finishSuccess();

    const onLoad = () => {
      if (typeof win.__QRDROP_MOUNT__ === "function") {
        finishSuccess();
        return;
      }
      settled = true;
      cleanup();
      script.remove();
      reject(new Error("QRDrop module did not expose mount handler"));
    };

    const onError = (event: Event) => {
      event.preventDefault?.();
      if (settled) return;
      settled = true;
      cleanup();
      script.remove();
      reject(new Error("Importing QRDrop module script failed"));
    };

    script.addEventListener("load", onLoad);
    script.addEventListener("error", onError);
    window.addEventListener("qrdrop:module-ready", onReady);
    document.body.append(script);
  });
}

async function ensureMainMount(attempts = 3): Promise<MountFn> {
  const win = window as QrDropWindow;
  if (typeof win.__QRDROP_MOUNT__ === "function") {
    return win.__QRDROP_MOUNT__;
  }
  if (pendingLoad) return pendingLoad;

  pendingLoad = (async () => {
    const baseUrl = resolveMainModuleUrl();
    let lastError: unknown;
    for (let attempt = 0; attempt < attempts; attempt += 1) {
      try {
        const target = attempt === 0 ? baseUrl : `${baseUrl}&retry=${attempt}`;
        return await loadModuleScriptOnce(target);
      } catch (err) {
        lastError = err;
        if (attempt + 1 < attempts) {
          await new Promise((r) => setTimeout(r, 250 * (attempt + 1)));
        }
      }
    }
    throw lastError instanceof Error ? lastError : new Error("Failed to load QRDrop module");
  })().finally(() => {
    pendingLoad = null;
  });

  return pendingLoad;
}

/** Platform mount. Product UI is the vanilla module at /qrdrop/main.js. */
export function QrDropHost() {
  const rootRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let cancelled = false;
    let dispose: (() => void) | undefined;
    (window as QrDropWindow).__QRDROP_HOST_MANAGED__ = true;

    const boot = async () => {
      const container = rootRef.current;
      if (!container) return;
      try {
        const mount = await ensureMainMount();
        if (cancelled || !rootRef.current) return;
        const cleanup = mount(rootRef.current);
        if (typeof cleanup === "function") dispose = cleanup;
      } catch (err) {
        if (cancelled || !rootRef.current) return;
        const msg = err instanceof Error ? err.message : "Failed to load QRDrop engine";
        rootRef.current.innerHTML = "";
        const wrap = document.createElement("div");
        wrap.className = "boot-line";
        const text = document.createElement("p");
        text.textContent = `Could not start QRDrop (${msg}). `;
        const retryBtn = document.createElement("button");
        retryBtn.type = "button";
        retryBtn.className = "ghost-button";
        retryBtn.textContent = "Retry";
        retryBtn.addEventListener("click", () => {
          void boot();
        });
        wrap.append(text, retryBtn);
        rootRef.current.append(wrap);
      }
    };

    void boot();

    return () => {
      cancelled = true;
      dispose?.();
    };
  }, []);

  return (
    <div id="qrdrop-app" ref={rootRef}>
      <p className="boot-line">QRDrop</p>
    </div>
  );
}
