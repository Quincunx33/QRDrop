import { useEffect } from "react";

/** Platform mount. Product UI is the vanilla module at /qrdrop/main.js. */
export function QrDropHost() {
  useEffect(() => {
    if (document.documentElement.dataset.qrdropBoot) return;
    document.documentElement.dataset.qrdropBoot = "1";
    const s = document.createElement("script");
    s.type = "module";
    s.src = "/qrdrop/main.js?v=1";
    document.body.appendChild(s);
  }, []);
  return (
    <div id="qrdrop-app">
      <p className="boot-line">QRDrop</p>
    </div>
  );
}
