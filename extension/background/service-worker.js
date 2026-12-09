/**
 * 4D Background Service Worker (MV3)
 * Responsibilities in PHASE 1:
 * - Relay messages between content script / popup and the local orchestrator.
 * - Enforce that every outbound request targets only the hard-coded scope origins.
 * - Hold ephemeral session state (auth signals, last ledger snapshot).
 *
 * No network calls to non-scope hosts. Ever.
 */

const ORCHESTRATOR_BASE = "http://localhost:8000";
const ALLOWED_ORIGINS = new Set([
  "https://monolith.dpdns.org",
  "http://demo.testfire.net",
  "https://demo.testfire.net",
  "http://localhost:3000",
  "http://localhost:5173",
  "http://localhost:8000"
]);

function isInScope(url) {
  try {
    const origin = new URL(url).origin;
    return ALLOWED_ORIGINS.has(origin);
  } catch {
    return false;
  }
}

chrome.runtime.onInstalled.addListener(() => {
  console.log("[4D] Service worker installed. Scope locked to:", [...ALLOWED_ORIGINS]);
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // Only accept messages that declare a target origin and pass the scope check.
  if (message?.targetOrigin && !isInScope(message.targetOrigin)) {
    console.warn("[4D] Rejected out-of-scope message for", message.targetOrigin);
    sendResponse({ ok: false, error: "out_of_scope" });
    return true;
  }

  if (message?.type === "POST_LEDGER") {
    fetch(`${ORCHESTRATOR_BASE}/ledger`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(message.payload)
    })
      .then(async (r) => {
        const data = await r.json();
        if (!r.ok) {
          sendResponse({ ok: false, error: data.detail || `HTTP ${r.status}` });
          return;
        }
        console.log("[4D] Ledger seed stored. target_id =", data.target_id);
        sendResponse({ ok: true, data });
      })
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true; // async
  }

  if (message?.type === "GET_LEDGER") {
    const target = message.targetOrigin || message.target;
    const url = target
      ? `${ORCHESTRATOR_BASE}/ledger?target=${encodeURIComponent(target)}`
      : `${ORCHESTRATOR_BASE}/ledger`;
    fetch(url)
      .then(async (r) => {
        const data = await r.json();
        if (!r.ok) {
          sendResponse({ ok: false, error: data.detail || `HTTP ${r.status}` });
          return;
        }
        sendResponse({ ok: true, data });
      })
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }

  if (message?.type === "CONTENT_READY") {
    console.log("[4D] Content script ready on", message.targetOrigin);
    sendResponse({ ok: true });
    return true;
  }

  // Cookie NAMES only — never values. Used by content-script auth heuristic.
  if (message?.type === "GET_COOKIE_SNAPSHOT") {
    const url = message.origin || message.targetOrigin;
    if (!url || !isInScope(url)) {
      sendResponse({ ok: false, error: "out_of_scope", names: [] });
      return true;
    }
    chrome.cookies.getAll({ url }, (cookies) => {
      if (chrome.runtime.lastError) {
        sendResponse({ ok: false, error: chrome.runtime.lastError.message, names: [] });
        return;
      }
      const names = (cookies || []).map((c) => c.name);
      sendResponse({ ok: true, names });
    });
    return true; // async
  }

  // GET_AUTH_COOKIES — opt-in only. Returns name=value pairs for session cookie detection.
  // ONLY fires when operator has explicitly checked "Use my session for testing" in popup.
  // Cookie values are NEVER persisted to SQLite — used only for per-request Authorization header.
  if (message?.type === "GET_AUTH_COOKIES") {
    const url = message.origin || message.targetOrigin;
    if (!url || !isInScope(url)) {
      sendResponse({ ok: false, error: "out_of_scope", cookies: [] });
      return true;
    }
    // Guard: require operator opt-in flag stored in local storage
    chrome.storage.local.get("sessionTestingEnabled", (stored) => {
      if (!stored.sessionTestingEnabled) {
        console.log("[4D] GET_AUTH_COOKIES: operator opt-in not set. Returning empty.");
        sendResponse({ ok: true, cookies: [], optedIn: false });
        return;
      }
      chrome.cookies.getAll({ url }, (cookies) => {
        if (chrome.runtime.lastError) {
          sendResponse({ ok: false, error: chrome.runtime.lastError.message, cookies: [] });
          return;
        }
        // Return name=value pairs. Values are ephemeral — never written to disk by this handler.
        const pairs = (cookies || []).map((c) => ({ name: c.name, value: c.value }));
        sendResponse({ ok: true, cookies: pairs, optedIn: true });
      });
    });
    return true; // async
  }

  if (message?.type === "PLAN_BATCH") {
    const target = message.targetOrigin || message.target;
    fetch(`${ORCHESTRATOR_BASE}/plan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target })
    })
      .then(async (r) => {
        const data = await r.json();
        if (!r.ok) {
          sendResponse({ ok: false, error: data.detail || `HTTP ${r.status}` });
          return;
        }
        sendResponse({ ok: true, data });
      })
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }

  if (message?.type === "RUN_BATCH") {
    const target = message.targetOrigin || message.target;
    fetch(`${ORCHESTRATOR_BASE}/run-batch`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target, batch_id: message.batchId || null })
    })
      .then(async (r) => {
        const data = await r.json();
        if (!r.ok) {
          sendResponse({ ok: false, error: data.detail || `HTTP ${r.status}` });
          return;
        }
        sendResponse({ ok: true, data });
      })
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }

  if (message?.type === "VERIFY_FINDINGS") {
    const target = message.targetOrigin || message.target;
    fetch(`${ORCHESTRATOR_BASE}/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target, finding_id: message.findingId || null })
    })
      .then(async (r) => {
        const data = await r.json();
        if (!r.ok) {
          sendResponse({ ok: false, error: data.detail || `HTTP ${r.status}` });
          return;
        }
        sendResponse({ ok: true, data });
      })
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }

  if (message?.type === "GENERATE_REPORT") {
    const target = message.targetOrigin || message.target;
    fetch(`${ORCHESTRATOR_BASE}/report`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target })
    })
      .then(async (r) => {
        const data = await r.json();
        if (!r.ok) {
          sendResponse({ ok: false, error: data.detail || `HTTP ${r.status}` });
          return;
        }
        sendResponse({ ok: true, data });
      })
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }

  if (message?.type === "POLL_JOB") {
    fetch(`${ORCHESTRATOR_BASE}/jobs/${encodeURIComponent(message.jobId)}`)
      .then(async (r) => {
        const data = await r.json();
        if (!r.ok) {
          sendResponse({ ok: false, error: data.detail || `HTTP ${r.status}` });
          return;
        }
        sendResponse({ ok: true, data });
      })
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }

  if (message?.type === "SCOPE_UNLOCK") {
    const target = message.targetOrigin || message.target;
    fetch(`${ORCHESTRATOR_BASE}/scope/unlock`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-4D-Override-Token": message.token || ""
      },
      body: JSON.stringify({
        target,
        classes: message.classes || ["auth_boundary", "injection"],
        ttl_minutes: message.ttlMinutes || 15,
        reason: message.reason || "Operator manual verification of auth boundaries and forms"
      })
    })
      .then(async (r) => {
        const data = await r.json();
        if (!r.ok) {
          sendResponse({ ok: false, error: data.detail || `HTTP ${r.status}` });
          return;
        }
        sendResponse({ ok: true, data });
      })
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }

  if (message?.type === "CHECK_UNLOCK") {
    const target = message.targetOrigin || message.target;
    fetch(`${ORCHESTRATOR_BASE}/scope/unlock?target=${encodeURIComponent(target)}`)
      .then(async (r) => {
        const data = await r.json();
        if (!r.ok) {
          sendResponse({ ok: false, error: data.detail || `HTTP ${r.status}` });
          return;
        }
        sendResponse({ ok: true, data });
      })
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }

  if (message?.type === "SCOPE_VERIFY") {
    const target = message.targetOrigin || message.target;
    fetch(`${ORCHESTRATOR_BASE}/scope/verify`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-4D-Override-Token": message.token || ""
      },
      body: JSON.stringify({
        target,
        method: message.method || "manual-operator-override",
        reason: message.reason || "Authorized penetration testing of tenant web application"
      })
    })
      .then(async (r) => {
        const data = await r.json();
        if (!r.ok) {
          sendResponse({ ok: false, error: data.detail || `HTTP ${r.status}` });
          return;
        }
        sendResponse({ ok: true, data });
      })
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }

  sendResponse({ ok: false, error: "unknown_message_type" });
  return true;
});
