# PDFGuard API reference

Base address in local use: `http://localhost:8000`. Bodies are JSON unless stated. Times are Unix seconds (UTC).

## Connect a web page

**Served by the backend (recommended).** Put the files in a `frontend/` folder at the repository root with an `index.html`, restart, and open `http://localhost:8000/ui/`. Use separate `.js` and `.css` files: inline scripts, inline styles and third-party hosts are blocked. Call the API with relative paths such as `fetch('/cases')`.

**Separate dev server.** Allow its exact origin before starting the backend, and send requests with `credentials: 'include'`. Use `localhost` for both addresses, otherwise the session cookie is not sent.

```powershell
$env:PDFGUARD_CORS_ORIGINS = "http://localhost:3000"
```

**No page yet.** Set `$env:PDFGUARD_ENABLE_DOCS = "1"`, start the server and open `http://localhost:8000/docs`. Sign in with `POST /auth/login`, then paste `csrf_token` under **Authorize**. This page needs internet access, so leave it off outside local testing.

## Authentication

- `POST /auth/login` sets the `pdfguard_session` cookie (HttpOnly, SameSite=Strict) and returns `csrf_token`.
- Send `X-CSRF-Token: <csrf_token>` on every `POST`, `PUT`, `PATCH` and `DELETE` except login.
- After a page reload, read the token again from `GET /auth/me`.

## Roles

| Permission | admin | analyst | viewer |
|---|:-:|:-:|:-:|
| `case.upload`, `case.rerun`, `case.delete`, `case.export` | yes | yes | no |
| `case.read_own` | yes | yes | no |
| `case.read_all` | yes | no | yes |
| `rules.read` | yes | yes | no |
| `rules.write`, `users.manage`, `audit.read` | yes | no | no |

An analyst works only with their own cases. Someone else's case answers `404`, exactly like a missing one.

## Errors

```json
{"error": {"code": "VALIDATION_ERROR", "message": "...", "request_id": "...",
           "details": [{"field": "username", "issue": "invalid_format"}]}}
```

`details` appears only for validation errors. Branch on `code`, not on `message`.

| Status | Code | Meaning |
|---|---|---|
| 400 | `BAD_REQUEST` | Malformed request, or more than one file |
| 401 | `AUTH_REQUIRED` | Not signed in |
| 401 | `AUTH_INVALID_CREDENTIALS` | Wrong login, inactive or locked account |
| 401 | `SESSION_EXPIRED` | Sign in again |
| 403 | `CSRF_FAILED` | Missing or wrong CSRF token |
| 403 | `FORBIDDEN` | Role does not allow this |
| 404 | `NOT_FOUND` | Missing, or not yours |
| 405 | `METHOD_NOT_ALLOWED` | Wrong HTTP method |
| 409 | `CONFLICT` | Current state does not allow it |
| 413 | `UPLOAD_TOO_LARGE` | Over the size limit |
| 415 | `UPLOAD_INVALID_TYPE` | File name does not end in `.pdf` |
| 422 | `UPLOAD_INVALID_PDF` | Empty, or not a PDF |
| 422 | `ANALYSIS_REJECTED` | Could not be parsed, or exceeded limits |
| 422 | `VALIDATION_ERROR` | Invalid field |
| 428 | `CONFIRMATION_REQUIRED` | Add `?confirm=true` |
| 429 | `RATE_LIMITED` | Wait for the `Retry-After` seconds |
| 500 | `INTERNAL_ERROR` | Unexpected failure; quote `request_id` |
| 503 | `ANALYSIS_UNAVAILABLE` | Analysis failed or server busy; retry |

## Session

| Request | Body | Success |
|---|---|---|
| `POST /auth/login` | `{"username", "password"}` | `200` session object |
| `GET /auth/me` | | `200` session object |
| `POST /auth/logout` | | `200 {"status": "ok"}` |
| `GET /health` (no login) | | `200 {"status": "ok"}` |

Session object:

```json
{"user": {"id": "...", "username": "sam", "role": "analyst", "last_login_at": 1795763395},
 "csrf_token": "...",
 "permissions": ["case.delete", "case.export", "case.read_own", "case.rerun", "case.upload", "rules.read"]}
```

## Cases

### Objects

Case:

```json
{"id": "...", "filename": "invoice.pdf", "sha256": "...", "size_bytes": 386,
 "status": "completed", "risk_score": 70, "severity": "high",
 "created_at": 1795763395, "updated_at": 1795763396}
```

- `status`: `processing`, `completed`, `encrypted`, `rejected`, `failed` (`queued` is reserved).
- `severity`: `low`, `medium`, `high`, or `null` when no score exists (encrypted, rejected, failed).

Result:

```json
{"id": 1, "status": "completed", "risk_score": 70, "severity": "high",
 "explanation": "...", "recommended_action": "Escalate for manual review.", "reason_code": null,
 "reasons": [{"indicator": "/OpenAction", "rule_id": "PDF-OPENACTION", "weight": 25,
              "explanation": "Document-open action detected"}],
 "indicators": [{"indicator": "/OpenAction", "location": "trailer//Root//OpenAction",
                 "reason": "Document-open action detected"}],
 "metadata": {"status": "completed", "encrypted": false, "pages": 1, "author": "", "title": ""},
 "rule_version": 1, "engine_version": "1.0", "thresholds": {"medium": 30, "high": 70},
 "latency_ms": 467, "created_at": 1795763396}
```

`reason_code` is set for unsuccessful analyses: `validation`, `parse_failed`, `timeout`, `memory_limit`, `worker_error`, `integrity_mismatch`, `busy`, `interrupted`.

`filename`, `title`, `author` and `location` come from the uploaded file. Always escape them (use `textContent`, not `innerHTML`).

### Upload

`POST /cases` as `multipart/form-data` with one field named `file`.

```javascript
const form = new FormData();
form.append('file', fileInput.files[0]);
await fetch('/cases', {method: 'POST', body: form, headers: {'X-CSRF-Token': token}});
```

- `201` `{"duplicate": false, "case": {...}, "result": {...}}`
- `200` with `"duplicate": true` when you already uploaded the same bytes.
- Errors: `400`, `413`, `415`, `422`, `429`, `503`.
- A rejected or failed analysis returns an error without an id. The case still appears in the list.

### Other case requests

| Request | Success | Notes |
|---|---|---|
| `GET /cases` | `{"items": [case], "total", "limit", "offset"}` | Newest first. Query: `status`, `severity`, `q` (name or hash, up to 100 characters), `limit` (1 to 200, default 50), `offset` |
| `GET /cases/summary` | `{"total", "by_status": {...}, "by_severity": {...}}` | Counts of the cases you can see |
| `GET /cases/{id}` | `{"case", "result", "history": [...], "available_actions": [...]}` | `available_actions`: any of `rerun`, `delete`, `export` |
| `POST /cases/{id}/rerun` | same shape as upload | `409` if the file is no longer stored or already processing |
| `DELETE /cases/{id}?confirm=true` | `{"status": "deleted"}` | `428` without confirm, `409` while processing. Evidence is kept in the database |
| `GET /cases/{id}/export` | JSON download | See below |

History entry: `{"id", "status", "risk_score", "severity", "rule_version", "engine_version", "created_at"}`.

Export report fields: `report_version`, `generated_at`, `notice`, `case`, `analysis` (a result), `history`, `rule_set`, `audit_trail`, `content_sha256`. The hash is SHA-256 of the report without `content_sha256`, serialized with sorted keys, no spaces and ASCII escapes.

## Scoring rules

| Request | Who | Success |
|---|---|---|
| `GET /rules` | analyst, admin | current rule set plus `editable_rules`, `editable_thresholds` |
| `GET /rules/versions` | analyst, admin | `{"items": [rule set]}` newest first |
| `PUT /rules?confirm=true` | admin | the new rule set |

Rule set: `{"version", "weights": {...}, "thresholds": {"medium", "high"}, "reason", "changed_by", "created_at"}`.

Change body (send only what differs):

```json
{"reason": "3 to 200 characters", "base_version": 1,
 "weights": {"/JavaScript": 20}, "thresholds": {"high": 80}}
```

Weights are whole numbers 0 to 100. `0 < medium < high <= 100`. `base_version` is optional; if it is stale the answer is `409`.

## Administration (admin only)

| Request | Body | Success |
|---|---|---|
| `GET /admin/users` | | `{"items": [user]}` |
| `POST /admin/users` | `{"username", "password", "role"}` | `201` user. `409` if the name exists |
| `PATCH /admin/users/{id}?confirm=true` | `{"role"?, "is_active"?}` | user. `409` for yourself or the last admin |
| `POST /admin/users/{id}/reset-password?confirm=true` | `{"password"}` | user |
| `GET /admin/audit` | | `{"items": [event], "total", "limit", "offset"}` |
| `POST /admin/audit/verify` | | `{"ok", "checked", "first_bad_id"}` |

- User: `{"id", "username", "role", "is_active", "locked", "failed_attempts", "created_at", "last_login_at"}`
- Username: 3 to 32 of letters, digits, `_ . -`. Password: 10 to 128, not equal to the username.
- Audit query: `action`, `outcome` (`success`, `denied`, `failure`), `actor_id`, `since`, `until`, `limit`, `offset`.
- Event: `{"id", "timestamp", "actor": {"id", "username", "role"} | null, "action", "outcome", "target_type", "target_id", "request_id", "source_ip", "detail": {...}}`

## Rate limits

Per 5 minutes: 20 logins per address; 30 uploads and re-runs, 30 exports, and 60 deletes or admin changes per user.
