# Threat model: backend, data and authentication

Covers the browser, API, accounts, storage and the hand-off to the analysis engine. Engine-internal threats are described in [security_engine.md](security_engine.md).

## Data flow and trust boundaries

```mermaid
flowchart LR
    subgraph untrusted [Untrusted]
        U[Browser or client]
        F[Uploaded PDF]
    end
    subgraph server [Server process]
        A[API: login, roles, CSRF, limits]
        S[Services]
        R[Repositories]
    end
    subgraph worker [Isolated child process]
        E[Security engine]
    end
    subgraph store [Local storage]
        D[(SQLite database)]
        T[[Private staging folder]]
    end
    U -- "B1: requests" --> A
    F -- "B1: upload" --> A
    A --> S
    S --> R
    R -- "B2: parameterized SQL" --> D
    S -- "B3: random file name" --> T
    S -- "B4: path and rules" --> E
    T -- "B4: file bytes" --> E
    E -- "B4: result" --> S
    A -- "B1: JSON only, never the file" --> U
```

| Boundary | Crossing |
|---|---|
| B1 | Client to server: everything from the client is untrusted |
| B2 | Application to database |
| B3 | Application to file system |
| B4 | Application to the process that parses hostile content |

## Assets

Accounts and sessions, uploaded files, analysis evidence, scoring rules, audit trail.

## Threats and mitigations

| ID | Threat (STRIDE) | Mitigation | Verified by | Remaining risk |
|---|---|---|---|---|
| T01 | Password guessing (spoofing) | scrypt, 10-character minimum, lockout after 5 failures, per-address login limit, identical error for every failure | `test_account_locks_after_repeated_failures_even_for_the_right_password`, `test_login_attempts_are_rate_limited_even_with_the_right_password` | Someone can lock a known username on purpose |
| T02 | Session theft or reuse (spoofing) | Random token in an HttpOnly, SameSite=Strict cookie; only its hash stored; idle and absolute expiry | `test_raw_session_token_is_not_stored`, `test_idle_session_expires_and_is_removed` | Local HTTP is unencrypted; use HTTPS and `PDFGUARD_COOKIE_SECURE=1` beyond one machine |
| T03 | Cross-site request forgery (tampering) | Per-session CSRF token on every state change; SameSite cookie; no cross-origin access unless listed | `test_csrf_token_is_not_valid_across_sessions`, `test_only_the_listed_origin_may_send_credentials` | A listed origin is fully trusted |
| T04 | Reading or changing another user's data (elevation, disclosure) | Server-side permission check on each route, ownership check on each case, same 404 for foreign and missing, denial audited | `test_every_role_and_permission_pair`, `test_someone_elses_case_looks_exactly_like_a_missing_one_and_is_logged` | Viewers can read every case by design |
| T05 | Oversized or anonymous uploads (denial of service) | Size limit enforced while streaming; body read only after login, CSRF, limit and role checks | `test_huge_chunked_body_without_content_length_is_cut_off`, `test_upload_body_is_not_read_before_the_access_checks` | No limit on unauthenticated request volume |
| T06 | Hostile PDF attacks the parser (denial of service, elevation) | Never executed; parsed in a child process with time and memory limits; capped concurrency; failures rejected | `test_engine_failures_map_to_safe_outcomes` | macOS applies a computation-only sandbox before parsing. Other platforms use process isolation. RSS is sampled and per-stream limits do not cap whole-document allocation. See the [engine guide](security_engine.md). |
| T07 | Path traversal through the file name (tampering) | Server-generated random name; client name is display text only; staging name pattern enforced | `test_filenames_are_display_only_and_never_reach_the_filesystem`, `test_staging_only_accepts_generated_names` | Staged files rely on operating-system folder permissions |
| T08 | SQL injection (tampering, disclosure) | Parameterized queries only; wildcard escaping in search | `test_sql_injection_in_username_is_just_data`, `test_search_wildcards_are_literal` | |
| T09 | Script injected through file name or PDF metadata (cross-site scripting) | Control characters removed and length capped; API returns JSON; pages may run only the application's own scripts | `test_frontend_files_are_served_with_a_self_only_policy` | Chrome checks markup in a displayed filename renders as literal text |
| T10 | Internal details or secrets in errors and logs (disclosure) | Fixed error messages; log and audit redaction; query strings dropped from access logs | `test_unhandled_exception_hides_internals`, `test_unhandled_errors_are_logged_without_secrets` | Pattern-based redaction cannot catch every secret |
| T11 | Denying or altering past actions (repudiation) | Append-only audit table enforced by triggers; hash chain; written in the same transaction as the action | `test_verify_detects_edit_made_by_bypassing_the_trigger`, `test_domain_change_and_audit_event_commit_or_roll_back_together` | Someone with file access could rebuild the whole chain or cut its newest entries |
| T12 | Weakening the scoring rules unnoticed (tampering) | Admin only, confirmation required, immutable versions, reason and old and new values audited | `test_changing_a_rule_changes_the_next_result_and_both_are_traceable`, `test_analyst_cannot_change_rules_and_the_attempt_is_logged` | A malicious admin can still change rules, visibly |
| T13 | Crash leaves misleading state (denial of service, integrity) | Transactions; interrupted cases marked failed at startup; partial files removed | `test_restart_marks_interrupted_cases_failed_with_an_explanation` | Assumes a single server process |
| T14 | Sensitive uploads kept too long (disclosure) | Rejected files removed at once, others after 7 days; never served back | `test_expired_files_and_sessions_are_purged_but_evidence_is_kept` | Files are not encrypted at rest |

## Assumptions

- One server process on a trusted machine, for local demonstration.
- The operating system restricts access to `data/`.
- Only approved or synthetic files are analysed. No real malware is collected or run.

## Not covered

Production hosting, multi-factor authentication, encryption at rest, and protection against an attacker who already controls the server.
