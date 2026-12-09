/**
 * Shared scope constants.
 * Must stay in sync with orchestrator/services/scope.py and manifest.json host_permissions.
 */

export const ALLOWED_ORIGINS = Object.freeze([
  "https://monolith.dpdns.org",
  "http://demo.testfire.net",
  "https://demo.testfire.net",
  "http://localhost:3000",
  "http://localhost:5173",
  "http://localhost:8000"
]);

export function isInScope(urlOrOrigin) {
  try {
    const origin = new URL(urlOrOrigin, "http://dummy").origin;
    return ALLOWED_ORIGINS.includes(origin);
  } catch {
    return false;
  }
}
