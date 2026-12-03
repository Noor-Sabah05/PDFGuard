# PDFGuard

PDFGuard inspects the structure of instructor-approved PDFs and reports the indicators, score and reasons behind each decision. FastAPI serves the browser workspace and API from one process. SQLite and private staging are local to the laptop.

## Parser setup on Windows and Linux

Use a local Docker engine running Linux containers. From the repository root, build the parser before starting the app:

```powershell
docker build -f backend/security_engine/Containerfile -t pdfguard-parser:local backend/security_engine
python -m pytest -q tests/test_security.py tests/test_performance.py
```

Only the engine directory enters the build context. Each analysis starts an unprivileged container with a read-only root, zero Linux capabilities, no external network, no host mounts, and CPU, memory, process and wall-time limits. The API fails the analysis if the local image or daemon is unavailable. Use a trusted local daemon and restrict access to the API service account. macOS continues to use the native computation-only profile. Rebuild the image after engine or dependency updates.

Set PDFGUARD_DATA_DIR to a private directory outside OneDrive for new deployments. For existing records, stop the server, back up the database and staging files together, restore them into the private directory, then start with the new path. Check synced copies separately.

### Audit rollback detection

An administrator can run `python -m backend.app.cli audit-checkpoint` to print the verified event ID and hash. Keep this JSON in an independently protected location outside the project and the database backups. Give the API account read-only access. Set PDFGUARD_AUDIT_CHECKPOINT to its absolute path before starting the server. Verification then checks both the chain and this recorded event. A missing or invalid configured checkpoint fails verification. Publish newer checkpoints regularly after verifying the previous one. Rollback after the most recent checkpoint remains possible. Without a checkpoint, verification covers internal chain consistency only.

Case history returns the latest full result and up to 200 history summaries; use the history_offset query parameter for older pages. Reports include the most recent 200 case events and analyses, total counts and explicit truncation flags. Staged-file expiry runs on startup and hourly while the service is running.

## Run the existing installation on this Mac

Open [PDFGuard in Chrome](http://127.0.0.1:8001/ui/). Sign in as `noor` for the analyst workflow or `admin` for rules and audit review. The [health endpoint](http://127.0.0.1:8001/health) returns `{"status":"ok"}`.

If the server is stopped, run the following in Terminal. Leave that terminal open and press Ctrl+C to stop it.

```bash
cd "/Users/admin/Desktop/IS project/PDFGuard"
./.venv/bin/python -m uvicorn backend.app.main:create_app --factory --host 127.0.0.1 --port 8001
```

Use one server process. Startup recovers interrupted analyses. Port 8001 avoids the existing service on port 8000.

## Install a fresh copy

Use the integrated branch `noor/frontend-and-audit` and Python 3.13. On a new Mac, from the repository directory:

```bash
python3.13 -m venv .venv
./.venv/bin/python -m pip install --upgrade pip
./.venv/bin/python -m pip install -r requirements-backend.txt
./.venv/bin/python -m backend.app.cli create-user --username admin --role admin
./.venv/bin/python -m backend.app.cli create-user --username noor --role analyst
```

Each account command prompts twice for a password of 10–128 characters. SQLite initializes automatically. On this laptop both accounts already exist. To transfer existing cases and accounts instead, stop the source server and restore its private `data/` directory into the fresh installation before starting it.

On Windows PowerShell, create the environment with `py -3.13 -m venv .venv` and use `.\.venv\Scripts\python.exe` in place of `./.venv/bin/python` for the commands above. Platform-specific parser protections are described in the engine guide.

## Verify the installation

Run from the repository directory. The evaluator uses temporary accounts and databases. It writes per-case expectations, actual outcomes and latency to JSON and CSV. The optional samples are generated training fixtures.

```bash
./.venv/bin/python -m pytest -q --junitxml=reports/tests.xml
./.venv/bin/python -m evaluation --out reports --samples
```

For the browser workflow, install Google Chrome and run:

```bash
./.venv/bin/python -m pip install playwright
./.venv/bin/python -m pytest -q tests/browser/workspace_flow.py --junitxml=reports/browser.xml
```

The browser test uses a temporary server and all three roles. Keep `data/` private when sharing the project. The database, uploads and local login details belong on the laptop.

Read the [operator guide](docs/user_guide.md), [administrator guide](docs/admin_guide.md), [API reference](docs/api.md), [database reference](docs/database.md), [engine guide](docs/security_engine.md) and [threat model](docs/threat_model.md).
