# Nexora test and readiness report

Run date: 2026-12-01. The latest UI-change run was executed in the canonical project under `backend`.

## Automated execution

Command:

```bat
npm test -- --test-reporter=tap
```

| Suite | Executed | Passed | Failed |
| --- | ---: | ---: | ---: |
| API, auth, configuration, antivirus protocol and HTTP health | 34 | 32 | 2 blocked |
| Frontend behavior and markup | 6 | 6 | 0 |
| ML and URL classification, including curated phishing/legitimate cases | 38 | 38 | 0 |
| Image and URL scanner | 27 | 27 | 0 |
| **Total** | **105** | **103** | **2 blocked** |

Latest full TAP run: `# tests 105`, `# pass 103`, `# fail 2`. The two HTTP smoke tests could not connect to the local test server: Windows returned `EACCES` for `127.0.0.1:<ephemeral-port>` in this sandbox. The test assertions did not run. The frontend suite was run separately and passed 6/6. Before the account-page change, the full suite passed 104/104. The passing checks include mocked ClamAV protocol/version responses and JWT invalidation; none of these replace a real antivirus or production environment.

The added checks cover production configuration rejection, ClamAV INSTREAM and VERSION parsing, `UNKNOWN` verdict persistence and safe display, request ID/log privacy, server-side session revocation at logout, and separation of sign-in/registration into `account.html`. Existing tests continue to cover account ownership filters, token claims, cookie/CSRF helpers, scanner input validation and curated URL/image regression examples.

## Dependency audit

Command: `npm audit` from `backend`.

Result: **found 0 vulnerabilities**. The audit required registry network access; it completed after that permission was granted. The lockfile already contained the patched dependency set, so this update added no package dependencies.

## Spec checks and status

| Test ID | Module | Status | Actual result / reason |
| --- | --- | --- | --- |
| AUTO-001 | Existing automated regressions | BLOCKED | 103/105 passed; two local HTTP checks hit sandbox `EACCES`, not an application assertion. Earlier pre-UI full run passed 104/104. |
| AUTO-002 | ClamAV protocol and verdict mapping | PASSED | Local mock verified request framing, signature parsing, version parsing, and fail-closed verdict mapping. |
| AUTO-003 | Liveness/readiness and image API smoke | BLOCKED | Latest run could not connect to local ephemeral server (`EACCES`); these checks passed in the earlier pre-UI 104-test run. |
| AUTH-LOGOUT-001 | JWT session revocation | PASSED | Mocked database confirmed logout increments token version; cookie logout without matching CSRF token returned 403. |
| UI-ACCOUNT-001 | Separate account page | PASSED | Frontend tests confirm auth forms/dashboard are on `account.html`, linked in navigation, and removed from `scan.html`. |
| INT-DB-001 | Real MongoDB registration/history/PDF/admin integration | BLOCKED | No dedicated test MongoDB URI/service was configured. |
| INT-AV-001 | Real ClamAV daemon, signatures and outage behavior | BLOCKED | No daemon/signature database was available; mock protocol only. |
| INT-REDIS-001 | Shared limiter across multiple instances and Redis outage | BLOCKED | Redis-backed limiter is not implemented and no Redis service was supplied. Current limits remain process-local. |
| E2E-001 | Browser flows across desktop/mobile browsers | BLOCKED | No browser automation environment/device matrix was available. |
| LOAD-001 | Real HTTP concurrency, latency, CPU and memory profiling | BLOCKED | No staging/deployed test target or load harness was provided; previous burst checks are middleware unit tests. |
| AUTH-RESET-001 | Password reset and email verification delivery | BLOCKED | No email provider/sender configuration exists; these flows are not implemented. |
| RECOVERY-001 | Database backup and restore | NOT RUN | No database URI or backup target was configured. Instructions are in `docs/BACKUP_RESTORE.md`. |
| ML-REPRO-001 | Reproducible independent ML train/validation/test evaluation | BLOCKED | Raw dated source datasets are absent; bundled model weights were not retrained. See `ML_EVALUATION.md`. |
| CSP-001 | Static-host CSP and HTTPS header verification | NOT RUN | No static hosting/CDN target was configured. Frontend inline handlers/styles need a compatible CSP rollout. |

## Interpretation

The frontend change tests pass. The latest full-suite run is not fully green because the sandbox denied loopback connections for two HTTP smoke tests. The project is **not production-ready or production-approved**. Tests do not replace MongoDB integration, a real ClamAV daemon, browser automation, Redis/multi-instance tests, external ML validation, or realistic load and recovery exercises. See `SECURITY_AUDIT.md`, `ML_EVALUATION.md`, and `docs/DEPLOYMENT.md` for remaining limits.
