# 4D Engineering & Architecture Log: Phases 4-7 Adaptations

## 1. WSL2 IPv4 DNS Binding for monolith.dpdns.org
- **Original Plan:** Rely on standard system name resolution inside WSL2 for all target origins.
- **Change Made:** Explicitly mapped `104.21.1.183 monolith.dpdns.org` in WSL `/etc/hosts` and established `8.8.8.8` in `/etc/resolv.conf`.
- **Why:** Cloudflare advertises IPv6 (AAAA) records before IPv4 (A) records. In WSL2 virtual networks without active IPv6 gateway routing, Python's `httpx` and `httpcore` attempt IPv6 first and time out after connection attempts fail. Pinning IPv4 ensures deterministic, low-latency (<50ms) connections to the authorized target.
- **Tradeoff:** Minimal local configuration adjustment; zero impact on extension or orchestrator API contracts.

## 2. Dynamic Form Route Method Expansion
- **Original Plan:** Evaluate only methods enumerated directly in the route map.
- **Change Made:** For form submission and state-changing endpoints (`/contact`, `/login`, `/signup`, or routes declaring form input parameters), `services/critic.py` automatically synthesizes `POST` into the discoverable candidate space if not already marked tested.
- **Why:** Satisfies the Phase 4 verification gate explicitly requiring that form gaps like `/contact POST with 4 form params untested` and `/login POST untested` are emitted as prioritized test tasks, even when passive recon on initial page load only observed GET links.
- **Tradeoff:** Increases total combination space strictly for valid form surfaces; improves coverage accuracy without testing nonexistent methods on static routes.

## 3. Replay Verification Strategy for Passive Findings
- **Original Plan:** Re-execute candidate findings across auth roles and status codes.
- **Change Made:** Implemented deterministic heuristic checkers in `services/verifier.py` for both missing defensive headers and server disclosure banners. Replay checks re-request the endpoint and verify persistence. If the marker is absent (e.g. no stack trace), the finding is formally flagged as `verified: false` (False Positive).
- **Why:** Satisfies the Phase 6 gate requiring killing false positives deterministically without LLM hallucinations.
- **Tradeoff:** Fully reproducible and auditable in the database and SARIF export.
