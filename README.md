# 4D — Extension-as-a-Service (EAAS) MVP

Authorized deep coverage ledger for enterprise web-app pentesting.  
Browser extension (Chrome MV3) + local Python orchestrator (FastAPI) + SQLite ledger.

**Scope-locked origins (hard-coded):**
- `https://monolith.dpdns.org`
- `http://localhost:3000`
- `http://localhost:5173`
- `http://localhost:8000` (orchestrator only)

---

## Folder tree

```
4D-Project/
├── README.md
├── extension/
│   ├── manifest.json
│   ├── background/
│   │   └── service-worker.js
│   ├── content/
│   │   └── content-script.js
│   ├── popup/
│   │   ├── popup.html
│   │   ├── popup.css
│   │   └── popup.js
│   └── shared/
│       └── scope.js
└── orchestrator/
    ├── main.py
    ├── models.py
    ├── requirements.txt
    ├── schema.sql
    └── services/
        ├── __init__.py
        ├── db.py
        └── scope.py
```

---

## Python setup (orchestrator)

```bash
cd orchestrator
/usr/bin/python3.13 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Pinned versions (`requirements.txt`):
```
fastapi==0.115.0
uvicorn[standard]==0.30.6
pydantic==2.9.2
aiosqlite==0.20.0
httpx==0.27.2
```

---

## Run the orchestrator

Binds to `0.0.0.0:8000` so Windows Chrome can reach the WSL service.

```bash
cd orchestrator
source .venv/bin/activate
python main.py
```

Or via uvicorn directly:

```bash
uvicorn main:app --host 0.0.0.0 --port 8000
```

Health check:

```bash
curl -s http://localhost:8000/health
```

**Windows + WSL:** if the extension gets "Connection refused" from `localhost:8000`, run this in **Windows PowerShell as Administrator**:

```powershell
netsh interface portproxy add v4tov4 listenport=8000 listenaddress=0.0.0.0 connectport=8000 connectaddress=$(wsl hostname -I).Trim()
```

Then retry the extension / `curl -s http://localhost:8000/health` from Windows.

---

## Load the extension in Chrome

1. Open `chrome://extensions`
2. Enable **Developer mode**
3. **Load unpacked** → select the `extension/` folder
4. Confirm the extension ID appears and there are no errors in the service-worker console

**Windows Chrome loading from WSL Kali:**

```
\\wsl$\kali\home\<user>\projects\4d\extension
```

Replace `<user>` with your Kali username.

---

## Verify the ledger seed landed in SQLite

After navigating an in-scope page (e.g. `https://monolith.dpdns.org` or `http://localhost:3000`):

```bash
cd orchestrator

sqlite3 4d_ledger.db "SELECT id, target, scope_verified FROM targets;"
sqlite3 4d_ledger.db "SELECT path FROM routes LIMIT 20;"
curl -s http://localhost:8000/ledger
```

DB file path defaults to `orchestrator/4d_ledger.db` (created on first run).

---

## Known issues / TODO

- [ ] DNS TXT token for `monolith.dpdns.org` is still placeholder (`4d-scope-pending-REPLACE-ME`); scope_verified stays false until real token is supplied.
- [ ] SPA history hooks catch client-side navigations, but very early XHRs before `document_idle` can be missed.
- [ ] Auth classification is heuristic (cookie names + storage keys + data-attrs); no JWT parsing yet.
- [ ] Popup is a raw JSON preview only — coverage map (routes × methods × auth) arrives in Phase 3.
- [ ] Task execution engine (httpx / nuclei) is Phase 4; `/tasks` currently stores only.
- [ ] No TypeScript build pipeline yet — extension sources are plain JS for the MVP skeleton.
- [ ] Safe-mode is enforced by contract defaults; mutating methods are not executed until explicitly unlocked.

---

**Stop here.** Run the stack locally and report back before any further phases.
