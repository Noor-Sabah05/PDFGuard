# PDFGuard

Static triage service for PDF files. It inspects a PDF without opening or running it, and returns a risk score, severity and the evidence behind them.

## Requirements

- Windows with PowerShell
- Python 3.11 or newer
- Git

## Setup

```powershell
git clone https://github.com/Noor-Sabah05/PDFGuard.git
cd PDFGuard
git switch backend/api-auth-audit
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-backend.txt
```

Create the first administrator (password of at least 10 characters):

```powershell
.\.venv\Scripts\python.exe -m backend.app.cli create-user --username admin --role admin
```

Start the server, then check <http://localhost:8000/health>:

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:create_app --factory --port 8000
```

Run the tests:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

### Browser integration test

With Google Chrome installed, run this from the repository root:

```powershell
.\.venv\Scripts\python.exe -m pip install playwright
.\.venv\Scripts\python.exe -m pytest -v tests/browser/workspace_flow.py --junitxml=reports/browser-results.xml
```

The test starts a local server on a free port with a temporary database, three test accounts, and a generated one-page PDF. It exercises upload, duplicate and invalid input, keyboard access to evidence, JSON download, viewer denial, audit verification, a rule change, rerun history, and loss of the session at a 390-pixel viewport. The XML file records the actual outcome for the rubric.

More: [API](docs/api.md) · [database](docs/database.md) · [admin guide](docs/admin_guide.md) · [threat model](docs/threat_model.md)
