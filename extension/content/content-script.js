/**
 * 4D Content Script — PHASE 2.5 Recon
 * Passive only. Never modifies requests, never injects payloads.
 * Collects DOM endpoints + live network traffic + auth signals,
 * then POSTs a Contract-1 Coverage Ledger seed via the background worker.
 *
 * PHASE 2.5 patches:
 *  1. SPA history hooks (pushState / replaceState / popstate) with 500ms debounce
 *  2. Auth cookie names via background chrome.cookies (names only, never values)
 *  3. Native-looking toString / name on patched fetch & XHR
 *
 * All DOM work is wrapped so a broken page cannot take the script down.
 */

(function () {
  "use strict";

  const ALLOWED = new Set([
    "https://monolith.dpdns.org",
    "http://demo.testfire.net",
    "https://demo.testfire.net",
    "http://localhost:3000",
    "http://localhost:5173"
  ]);

  const STATIC_ASSET_PATTERNS = [
    /^\/_next\/static\//,
    /^\/_next\/image/,
    /\.(js|mjs|css|map|woff2?|ttf|eot|otf|ico|png|jpe?g|webp|gif|svg|avif|mp4|webm|mp3|wav)$/i,
    /^\/favicon\.ico$/,
    /^\/robots\.txt$/,
    /^\/sitemap\.xml$/,
    /^\/llms\.txt$/,
    /^\/\.well-known\//
  ];
  let staticSkipped = 0;
  function isStaticAsset(path) {
    return STATIC_ASSET_PATTERNS.some((re) => re.test(path));
  }

  const origin = window.location.origin;
  if (!ALLOWED.has(origin)) {
    console.warn("[4D] Content script on out-of-scope origin — aborting.", origin);
    return;
  }

  // ---------- shared state ----------
  /** @type {Map<string, {path:string, methods:Set<string>, params:Set<string>}>} */
  const routeMap = new Map();
  let authState = "anon";
  let seeded = false;
  let lastPostedRouteCount = 0;
  /** @type {string[]} cookie names from background (never values) */
  let cookieNames = [];
  let spaDebounceTimer = null;
  /** @type {Map<string, {method:string, path:string, params:string[], from:string}>} */
  const discoveredWrites = new Map();

  function recordDiscoveredWrite(method, path, params) {
    if (!path || !method) return;
    const m = method.toUpperCase();
    if (m === "GET") return;
    console.log("[4D] captured write:", m, path);
    const key = `${m}:${path}`;
    const pArr = Array.from(params || []).sort();
    if (!discoveredWrites.has(key)) {
      discoveredWrites.set(key, {
        method: m,
        path: path,
        params: pArr,
        from: "network"
      });
    } else {
      const existing = discoveredWrites.get(key);
      const combined = new Set([...existing.params, ...pArr]);
      existing.params = Array.from(combined).sort();
    }
    // Auto-reseed ledger on write discovery
    if (spaDebounceTimer) clearTimeout(spaDebounceTimer);
    spaDebounceTimer = setTimeout(() => {
      seeded = false;
      postSeed(buildLedgerSeed());
    }, 300);
  }

  // ---------- helpers ----------
  function safe(fn) {
    try {
      return fn();
    } catch (e) {
      console.warn("[4D] recon error (non-fatal):", e.message);
      return null;
    }
  }

  function normalizePath(raw) {
    if (!raw || typeof raw !== "string") return null;
    try {
      const u = new URL(raw, origin);
      if (u.origin !== origin) return null;
      let p = u.pathname || "/";
      if (p.length > 1 && p.endsWith("/")) p = p.slice(0, -1);
      return p;
    } catch {
      return null;
    }
  }

  function extractParamsFromUrl(raw) {
    const params = new Set();
    try {
      const u = new URL(raw, origin);
      u.searchParams.forEach((_, key) => params.add(key));
      const segs = (u.pathname || "").split("/").filter(Boolean);
      segs.forEach((seg, i) => {
        if (/^\d+$/.test(seg) || /^[0-9a-f-]{8,}$/i.test(seg)) {
          params.add(`path_seg_${i}`);
        }
      });
    } catch {
      /* ignore */
    }
    return params;
  }

  function addRoute(path, method, extraParams) {
    if (!path) return;
    if (isStaticAsset(path)) { staticSkipped++; return; }
    const m = (method || "GET").toUpperCase();
    if (!routeMap.has(path)) {
      routeMap.set(path, { path, methods: new Set(), params: new Set() });
    }
    const entry = routeMap.get(path);
    entry.methods.add(m);
    if (extraParams) extraParams.forEach((p) => entry.params.add(p));
  }

  // ---------- 1. DOM Recon ----------
  function harvestDOM() {
    safe(() => {
      document.querySelectorAll("a[href]").forEach((el) => {
        const href = el.getAttribute("href");
        const path = normalizePath(href);
        if (path) addRoute(path, "GET", extractParamsFromUrl(href));
      });
    });

    safe(() => {
      document.querySelectorAll("form").forEach((form) => {
        const action = form.getAttribute("action") || window.location.pathname;
        const method = (form.getAttribute("method") || "GET").toUpperCase();
        const path = normalizePath(action);
        const params = new Set();
        form.querySelectorAll("input[name], select[name], textarea[name]").forEach((inp) => {
          const name = inp.getAttribute("name");
          if (name) params.add(name);
        });
        if (path) addRoute(path, method, params);
      });
    });

    safe(() => {
      document.querySelectorAll("script[src], link[href]").forEach((el) => {
        const raw = el.getAttribute("src") || el.getAttribute("href");
        const path = normalizePath(raw);
        if (path) addRoute(path, "GET", extractParamsFromUrl(raw));
      });
    });

    safe(() => {
      document.querySelectorAll("input[name], select[name], textarea[name]").forEach((inp) => {
        const name = inp.getAttribute("name");
        if (name) {
          const path = normalizePath(window.location.href);
          if (path) addRoute(path, "GET", new Set([name]));
        }
      });
    });
  }

  // ---------- 2. Network Hooking (observe only) + native signature ----------
  function installNetworkHooks() {
    safe(() => {
      const originalFetch = window.fetch;
      function patchedFetch(input, init) {
        try {
          const url = typeof input === "string" ? input : (input && input.url) || "";
          const method = (init && init.method) || (input && input.method) || "GET";
          const path = normalizePath(url);
          if (path) {
            const params = extractParamsFromUrl(url);
            if (init && init.body) {
              if (typeof FormData !== "undefined" && init.body instanceof FormData) {
                for (const key of init.body.keys()) {
                  if (key) params.add(key);
                }
              } else if (typeof URLSearchParams !== "undefined" && init.body instanceof URLSearchParams) {
                for (const key of init.body.keys()) {
                  if (key) params.add(key);
                }
              } else if (typeof init.body === "string") {
                try {
                  const parsed = JSON.parse(init.body);
                  if (parsed && typeof parsed === "object") {
                    Object.keys(parsed).forEach((k) => params.add(k));
                  }
                } catch {
                  init.body.split("&").forEach((pair) => {
                    const key = pair.split("=")[0];
                    if (key) params.add(decodeURIComponent(key));
                  });
                }
              }
            }
            addRoute(path, method, params);
            if (method !== "GET") {
              recordDiscoveredWrite(method, path, params);
            }
          }
        } catch (e) {
          /* never break the page */
        }
        return originalFetch.apply(this, arguments);
      }
      // Preserve native-looking signature
      try {
        Object.defineProperty(patchedFetch, "name", { value: "fetch" });
        patchedFetch.toString = function () {
          return "function fetch() { [native code] }";
        };
      } catch {
        /* ignore */
      }
      window.fetch = patchedFetch;
    });

    safe(() => {
      const origOpen = XMLHttpRequest.prototype.open;
      const origSend = XMLHttpRequest.prototype.send;

      function patchedOpen(method, url) {
        this.__4d = { method: (method || "GET").toUpperCase(), url: url || "" };
        return origOpen.apply(this, arguments);
      }
      function patchedSend(body) {
        try {
          if (this.__4d) {
            const path = normalizePath(this.__4d.url);
            if (path) {
              const params = extractParamsFromUrl(this.__4d.url);
              if (body) {
                if (typeof FormData !== "undefined" && body instanceof FormData) {
                  for (const key of body.keys()) {
                    if (key) params.add(key);
                  }
                } else if (typeof URLSearchParams !== "undefined" && body instanceof URLSearchParams) {
                  for (const key of body.keys()) {
                    if (key) params.add(key);
                  }
                } else if (typeof body === "string") {
                  try {
                    const parsed = JSON.parse(body);
                    if (parsed && typeof parsed === "object") {
                      Object.keys(parsed).forEach((k) => params.add(k));
                    }
                  } catch {
                    body.split("&").forEach((pair) => {
                      const key = pair.split("=")[0];
                      if (key) params.add(decodeURIComponent(key));
                    });
                  }
                }
              }
              addRoute(path, this.__4d.method, params);
              if (this.__4d.method !== "GET") {
                recordDiscoveredWrite(this.__4d.method, path, params);
              }
            }
          }
        } catch (e) {
          /* ignore */
        }
        return origSend.apply(this, arguments);
      }

      try {
        Object.defineProperty(patchedOpen, "name", { value: "open" });
        patchedOpen.toString = function () {
          return "function open() { [native code] }";
        };
        Object.defineProperty(patchedSend, "name", { value: "send" });
        patchedSend.toString = function () {
          return "function send() { [native code] }";
        };
      } catch {
        /* ignore */
      }

      XMLHttpRequest.prototype.open = patchedOpen;
      XMLHttpRequest.prototype.send = patchedSend;
    });
  }

  // ---------- 3. Auth State Detection (cookies via background — names only) ----------
  function requestCookieNames() {
    return new Promise((resolve) => {
      chrome.runtime.sendMessage(
        { type: "GET_COOKIE_SNAPSHOT", origin: origin, targetOrigin: origin },
        (response) => {
          if (chrome.runtime.lastError || !response || !response.ok) {
            resolve([]);
            return;
          }
          resolve(Array.isArray(response.names) ? response.names : []);
        }
      );
    });
  }

  function detectAuth() {
    safe(() => {
      const signals = [];

      // Cookie NAMES only (from background chrome.cookies — never values)
      const cookieHints = ["session", "sess", "auth", "token", "jwt", "sid", "login", "user"];
      if (cookieNames.some((n) => cookieHints.some((h) => n.toLowerCase().includes(h)))) {
        signals.push("cookie");
      }

      // localStorage / sessionStorage keys
      const storageKeys = [];
      try {
        for (let i = 0; i < localStorage.length; i++) {
          storageKeys.push(localStorage.key(i) || "");
        }
        for (let i = 0; i < sessionStorage.length; i++) {
          storageKeys.push(sessionStorage.key(i) || "");
        }
      } catch {
        /* private mode / blocked */
      }
      const tokenHints = ["token", "jwt", "access_token", "id_token", "auth", "session", "user"];
      if (storageKeys.some((k) => tokenHints.some((h) => k.toLowerCase().includes(h)))) {
        signals.push("storage");
      }

      if (document.querySelector("[data-user], [data-auth], [data-logged-in]")) {
        signals.push("dom-attr");
      }

      authState = signals.length > 0 ? "user" : "anon";
    });
  }

  // ---------- SPA routing hooks ----------
  function onSpaNavigation() {
    if (spaDebounceTimer) clearTimeout(spaDebounceTimer);
    spaDebounceTimer = setTimeout(async () => {
      const before = routeMap.size;
      harvestDOM();
      cookieNames = await requestCookieNames(); // refresh before detectAuth
      detectAuth();
      const after = routeMap.size;
      const delta = after - before;
      if (delta > 0 || after > lastPostedRouteCount) {
        console.log("[4D] SPA navigation — new routes discovered:", delta, "total:", after);
        seeded = false; // allow re-post
        postSeed(buildLedgerSeed());
      }
    }, 500);
  }

  function installSpaHooks() {
    safe(() => {
      const origPush = history.pushState;
      const origReplace = history.replaceState;

      history.pushState = function () {
        const ret = origPush.apply(this, arguments);
        onSpaNavigation();
        return ret;
      };
      history.replaceState = function () {
        const ret = origReplace.apply(this, arguments);
        onSpaNavigation();
        return ret;
      };

      window.addEventListener("popstate", onSpaNavigation);
    });
  }

  // ---------- 4. Build & POST Ledger Seed ----------
  function buildLedgerSeed() {
    const routes = [];
    routeMap.forEach((entry) => {
      routes.push({
        path: entry.path,
        methods: Array.from(entry.methods).sort(),
        params: Array.from(entry.params).sort(),
        tested: [],
        vuln_classes_checked: [],
        coverage_score: 0.0
      });
    });

    const current = normalizePath(window.location.href);
    if (current && !routeMap.has(current)) {
      routes.push({
        path: current,
        methods: ["GET"],
        params: Array.from(extractParamsFromUrl(window.location.href)),
        tested: [],
        vuln_classes_checked: [],
        coverage_score: 0.0
      });
    }

    const auth_states = authState === "user" ? ["anon", "user"] : ["anon"];

    const write_endpoints = Array.from(discoveredWrites.values());

    const csrf_tokens = harvestCsrfTokens();

    return {
      target: origin,
      scope_verified: false,
      auth_states,
      auth_state_current: authState,
      routes,
      findings: [],
      write_endpoints,
      csrf_tokens
    };
  }

  function harvestCsrfTokens() {
    const tokens = {};
    safe(() => {
      document.querySelectorAll("meta[name*='csrf'], meta[name*='xsrf']").forEach((el) => {
        const name = el.getAttribute("name");
        const content = el.getAttribute("content");
        if (name && content) tokens[name] = content;
      });
      document.querySelectorAll("input[type='hidden']").forEach((el) => {
        const name = el.getAttribute("name") || "";
        const val = el.getAttribute("value") || "";
        if (name && val) {
          const lower = name.toLowerCase();
          if (lower.includes("csrf") || lower.includes("xsrf") || lower.includes("token")) {
            tokens[name] = val;
          }
        }
      });
    });
    return tokens;
  }

  function postSeed(ledger) {
    if (seeded) return;
    seeded = true; // prevent concurrent posts; rolled back on failure

    chrome.runtime.sendMessage(
      {
        type: "POST_LEDGER",
        targetOrigin: origin,
        payload: ledger
      },
      (response) => {
        if (chrome.runtime.lastError) {
          console.warn("[4D] Background relay failed:", chrome.runtime.lastError.message);
          seeded = false;
          return;
        }
        if (response && response.ok) {
          // Update only after confirmed success
          lastPostedRouteCount = routeMap.size;
          console.log("[4D] Ledger seed accepted by orchestrator.", {
            routes: ledger.routes.length,
            auth: ledger.auth_states,
            target: ledger.target
          });
        } else {
          console.warn("[4D] Orchestrator rejected seed:", response);
          seeded = false;
        }
      }
    );
  }

  function installFormSubmitHook() {
    safe(() => {
      document.addEventListener("submit", (e) => {
        try {
          const form = e.target;
          if (!form || form.tagName !== "FORM") return;
          const method = (form.getAttribute("method") || "GET").toUpperCase();
          const action = form.getAttribute("action") || window.location.pathname;
          const path = normalizePath(action);
          if (path && method !== "GET") {
            const params = new Set();
            if (form.elements) {
              for (let i = 0; i < form.elements.length; i++) {
                const el = form.elements[i];
                if (el.name) params.add(el.name);
              }
            }
            recordDiscoveredWrite(method, path, params);
            postSeed(buildLedgerSeed());
          }
        } catch (err) {
          /* ignore */
        }
      }, true);
    });
  }

  // ---------- Orchestrate ----------
  async function runRecon() {
    window.addEventListener("__4D_RECON_EVENT", (e) => {
      try {
        const detail = e.detail;
        if (!detail || !detail.url) return;
        const path = normalizePath(detail.url);
        if (!path) return;
        const method = (detail.method || "GET").toUpperCase();
        const params = extractParamsFromUrl(detail.url);
        if (detail.body && typeof detail.body === "string") {
          try {
            const parsed = JSON.parse(detail.body);
            if (parsed && typeof parsed === "object") {
              Object.keys(parsed).forEach((k) => params.add(k));
            }
          } catch {
            detail.body.split("&").forEach((pair) => {
              const k = pair.split("=")[0];
              if (k) params.add(decodeURIComponent(k));
            });
          }
        }
        addRoute(path, method, params);
        if (method !== "GET") {
          recordDiscoveredWrite(method, path, params);
        }
      } catch {}
    });

    installNetworkHooks();
    installFormSubmitHook();
    installSpaHooks();
    harvestDOM();

    // Cookie names from background (HttpOnly-safe, names only)
    cookieNames = await requestCookieNames();
    detectAuth();

    setTimeout(async () => {
      harvestDOM();
      cookieNames = await requestCookieNames();
      detectAuth();
      const seed = buildLedgerSeed();
      console.log("[4D] Recon complete — seeding ledger with", seed.routes.length, "routes", "static skipped:", staticSkipped);
      postSeed(seed);
    }, 1500);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => {
      runRecon();
    });
  } else {
    runRecon();
  }

  window.__4d_reseed = function () {
    seeded = false;
    harvestDOM();
    detectAuth();
    postSeed(buildLedgerSeed());
  };
})();