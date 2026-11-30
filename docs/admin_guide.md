# Administrator guide

An administrator manages users and scoring rules, and reviews the audit log. Admins can also do everything an analyst can.

Sign in as `admin` at the [local workspace](http://127.0.0.1:8001/ui/). Use **Audit log** and **Scoring rules** on the dashboard. User listing, role changes and disabling accounts are available through the [admin API](api.md#administration-admin-only).

## First administrator on a fresh database

```bash
./.venv/bin/python -m backend.app.cli create-user --username admin --role admin
```

Keep at least two administrator accounts, so that one can recover the other.

## Running the server

Run **one** server process, without `--workers` or `--reload`. The database and uploaded files are kept in `data/`.

Use the startup command in the [README](../README.md). This laptop serves the UI on port 8001. Settings are optional environment variables, read at startup.

| Variable | Default | Meaning |
|---|---|---|
| `PDFGUARD_DATA_DIR` | `data/` | Database and staged uploads |
| `PDFGUARD_FRONTEND_DIR` | `frontend/` | Folder served at `/ui` |
| `PDFGUARD_CORS_ORIGINS` | none | Comma-separated origins allowed to call the API |
| `PDFGUARD_ENABLE_DOCS` | `0` | Interactive API docs at `/docs` |
| `PDFGUARD_COOKIE_SECURE` | `0` | Set `1` when served over HTTPS |
| `PDFGUARD_MAX_UPLOAD_BYTES` | `10485760` | Upload limit, at most 10 MB |
| `PDFGUARD_SESSION_IDLE_SECONDS` | `1800` | Sign out after inactivity |
| `PDFGUARD_SESSION_ABSOLUTE_SECONDS` | `28800` | Longest session |
| `PDFGUARD_LOGIN_MAX_FAILURES` | `5` | Wrong passwords before lockout |
| `PDFGUARD_LOGIN_LOCKOUT_SECONDS` | `900` | Lockout length |
| `PDFGUARD_STAGED_RETENTION_DAYS` | `7` | How long uploaded files are kept |
| `PDFGUARD_MAX_CONCURRENT_ANALYSES` | `2` | Analyses running at once |
| `PDFGUARD_ANALYSIS_TIMEOUT_SECONDS` | `10` | Time limit per analysis |
| `PDFGUARD_ANALYSIS_MEMORY_MB` | `256` | Memory limit per analysis |
| `PDFGUARD_ANALYSIS_WAIT_SECONDS` | `15` | Wait for a free analysis slot |
| `PDFGUARD_RATE_WINDOW_SECONDS` | `300` | Rate-limit window |
| `PDFGUARD_RATE_LIMIT_LOGIN` | `20` | Logins per window per address |
| `PDFGUARD_RATE_LIMIT_ANALYSIS` | `30` | Uploads and re-runs per user |
| `PDFGUARD_RATE_LIMIT_EXPORT` | `30` | Exports per user |
| `PDFGUARD_RATE_LIMIT_SENSITIVE` | `60` | Deletes and admin changes per user |
| `PDFGUARD_LOG_LEVEL` | `INFO` | Server log level |

## Users

| Task | Request |
|---|---|
| List accounts and see who is locked | `GET /admin/users` |
| Add an account | `POST /admin/users` |
| Change a role | `PATCH /admin/users/{id}?confirm=true` with `{"role": "viewer"}` |
| Disable an account | `PATCH /admin/users/{id}?confirm=true` with `{"is_active": false}` |
| Set a new password and unlock | `POST /admin/users/{id}/reset-password?confirm=true` |

Choose the lowest role that works:

- **viewer**: reads all cases and changes nothing.
- **analyst**: uploads files and manages only their own cases.
- **admin**: full control.

Disabling a user ends their sessions immediately. You cannot change or disable your own account, and the last active admin cannot be removed.

## Scoring rules

Edit the weights or thresholds, enter a reason, select **Save new version** and confirm. Open a case and choose **Rerun analysis** to compare its history. The equivalent API calls are below.

1. `GET /rules` shows the current weights and thresholds.
2. `PUT /rules?confirm=true` with a `reason` and only the values to change.
3. Re-run a case (`POST /cases/{id}/rerun`) to see the effect.

Engine upgrades append any newly introduced rules and audit the added defaults. Each change creates a new version. Earlier results keep the version that scored them. There is no undo: to revert, send the old values as a new change.

Lowering weights or raising thresholds makes the system less strict. Record why in `reason`.

## Audit log

Filter by action or outcome on the dashboard. Select **Verify audit chain** to check consistency of the stored entries. A local database administrator with full file access can rewrite the chain, so preserve a separate trusted backup.

- `GET /admin/audit` lists events. Filter by `action`, `outcome`, `actor_id`, `since`, `until`.
- `POST /admin/audit/verify` checks that entries have not been edited or removed.

Review regularly:

| Look for | Filter |
|---|---|
| Password guessing | `action=auth.lockout`, `action=ratelimit.blocked` |
| Attempts beyond a role | `action=authz.denied` |
| Forged requests | `action=auth.csrf_failed` |
| Rule changes | `action=rules.change` |
| Analysis problems | `action=case.analyze&outcome=failure` |
| Recovery after a restart | `action=system.recovery` |

If `verify` returns `"ok": false`, stop the server, copy `data/` as evidence, and investigate from `first_bad_id`.

## Recovery

| Situation | Action |
|---|---|
| A user forgot their password or is locked out | Reset it as above, or wait 15 minutes for the lock to expire |
| No admin can sign in | On the server: `./.venv/bin/python -m backend.app.cli reset-password --username admin` |
| Server stopped during an analysis | Start it again. The case is marked `failed`; re-run it |
| Case is `failed` | Re-run it. If it keeps failing, treat the file as untrusted |
| Database backup | Stop the server and copy `data/` |

## Data retention

Uploaded files are removed after 7 days, and immediately when a case is deleted or a file is rejected. Case records, results and audit events are kept. Uploaded files are never offered for download.

## Handling results

- `high` or `medium`: review before releasing the file to anyone.
- `low`: the score is below the configured medium threshold. Check the findings even when the score is low.
- `encrypted`: contents were not analysed. Review manually.
- `rejected` or `failed`: treat as untrusted.

Do not open suspicious files in a PDF viewer to check them.
