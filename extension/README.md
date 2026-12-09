# 4D Orchestrator & Extension

Enterprise-grade defensive pentest engine and browser extension (Extension-as-a-Service).

## Environment Configuration

### Scope Override & Safe Mode Token (`4D_OVERRIDE_TOKEN`)
Active testing and state-changing requests (POST/PUT/DELETE) are locked behind authorization gates and safe mode by default.

To configure the operator override token, export the `4D_OVERRIDE_TOKEN` environment variable before starting the orchestrator:

```bash
export 4D_OVERRIDE_TOKEN="<your-operator-override-token>"
```

If `4D_OVERRIDE_TOKEN` is unset, all administrative unlock endpoints return `HTTP 503 ("override disabled")`.

---

## Administrative Endpoints

### 1. Scope Verification Override (`POST /scope/verify`)
Unlocks a target origin for active testing. Requires the `X-4D-Override-Token` header and a descriptive audit reason (minimum 10 characters).

```bash
curl -X POST http://localhost:8000/scope/verify \
  -H "Content-Type: application/json" \
  -H "X-4D-Override-Token: $4D_OVERRIDE_TOKEN" \
  -d '{
    "target": "https://monolith.dpdns.org",
    "method": "manual-operator-override",
    "reason": "Authorized penetration testing of tenant web application"
  }'
```

Every invocation logs the first 8 characters of `sha256(token)`, requested timestamp, client IP, and operator reason to the `scope_overrides` audit table.

---

### 2. Time-Boxed Safe Mode Unlock (`POST /scope/unlock`)
Temporarily releases the safe-mode lock for specific vulnerability classes (e.g. `auth_boundary`, `injection`), enabling mutating HTTP methods (POST, PUT, DELETE) to run for testing authentication boundaries and form inputs.

```bash
curl -X POST http://localhost:8000/scope/unlock \
  -H "Content-Type: application/json" \
  -H "X-4D-Override-Token: $4D_OVERRIDE_TOKEN" \
  -d '{
    "target": "https://monolith.dpdns.org",
    "classes": ["auth_boundary", "injection"],
    "ttl_minutes": 15,
    "reason": "Operator verification of login and contact forms"
  }'
```

Returns `{ unlock_id, target, classes, expires_at }`. State-changing tasks executed under this unlock record the `unlock_id` in `task_log`.

---

### 3. Check Active Unlock Status (`GET /scope/unlock?target=...`)
```bash
curl "http://localhost:8000/scope/unlock?target=https://monolith.dpdns.org"
```

---

### 4. Non-Blocking Batch Execution (`POST /run-batch`)
Returns immediately with `{ job_id, status: "running" }`:

```bash
curl -X POST http://localhost:8000/run-batch \
  -H "Content-Type: application/json" \
  -d '{"target": "https://monolith.dpdns.org"}'
```

Poll progress at `GET /jobs/{job_id}`:
```bash
curl http://localhost:8000/jobs/JOB-12345678
```
