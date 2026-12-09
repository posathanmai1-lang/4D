/**
 * 4D Main-World Network Hook (MV3)
 * Injected at document_start in world: "MAIN".
 * Intercepts page-level window.fetch and XMLHttpRequest before framework bundles execute.
 * Dispatches __4D_RECON_EVENT to the isolated-world content script.
 * Never modifies requests or adds latency.
 */
(function () {
  "use strict";

  function dispatchRecon(method, url, body) {
    try {
      window.dispatchEvent(
        new CustomEvent("__4D_RECON_EVENT", {
          detail: {
            method: (method || "GET").toUpperCase(),
            url: typeof url === "string" ? url : (url && url.url) || "",
            body: typeof body === "string" ? body : null
          }
        })
      );
    } catch {
      /* ignore */
    }
  }

  try {
    const origFetch = window.fetch;
    window.fetch = function (input, init) {
      try {
        const url = typeof input === "string" ? input : (input && input.url) || "";
        const method = (init && init.method) || (input && input.method) || "GET";
        const body = (init && init.body) || null;
        dispatchRecon(method, url, body);
      } catch {
        /* ignore */
      }
      return origFetch.apply(this, arguments);
    };
    try {
      Object.defineProperty(window.fetch, "name", { value: "fetch" });
    } catch {}
  } catch {}

  try {
    const origOpen = XMLHttpRequest.prototype.open;
    const origSend = XMLHttpRequest.prototype.send;

    XMLHttpRequest.prototype.open = function (method, url) {
      this.__4d_main = { method: method || "GET", url: url || "" };
      return origOpen.apply(this, arguments);
    };

    XMLHttpRequest.prototype.send = function (body) {
      try {
        if (this.__4d_main) {
          dispatchRecon(this.__4d_main.method, this.__4d_main.url, body);
        }
      } catch {
        /* ignore */
      }
      return origSend.apply(this, arguments);
    };
  } catch {}
})();
