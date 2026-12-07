# Nexora API reference

All endpoints are under `/api`, use JSON request bodies unless noted, and return an `X-Request-ID` header. Request logs omit query values, submitted URLs, passwords, tokens, and image bytes.

| Method and path | Access | Purpose |
| --- | --- | --- |
| `GET /api/health` | Public | Service/model/account, Web Risk and antivirus configuration status |
| `GET /api/health/live` | Public | Process liveness |
| `GET /api/health/ready` | Public | Model and configured database readiness; production also requires configured ClamAV |
| `POST /api/scan-url` | Public, optional session | Scan one URL; external lookup is opt-in with `externalLookup: true` |
| `POST /api/scan-image` | Public, optional session | Scan Base64 image bytes, max 10 MB |
| `POST /api/scan-urls-batch` | Public, optional session | Scan up to 20 URLs |
| `GET /api/auth/status`, `GET /api/auth/csrf` | Public | Account availability and CSRF bootstrap |
| `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout` | Public | Account lifecycle; logout requires CSRF for cookie sessions and revokes active JWT sessions |
| `GET /api/auth/me` | Signed in | Current account |
| `GET /api/scans?limit=50&before=<id>` | Signed in | Paginated, account-scoped scan history; response includes `nextCursor` |
| `DELETE /api/scans/:id` | Signed in | Delete an owned scan |
| `GET /api/scans/:id/report.pdf` | Signed in | Download an owned PDF report |
| `GET /api/analytics` | Signed in | Account-scoped aggregates |
| `/api/admin/*` | Admin | Admin overview, users, and role management |

Validation errors return 400, bodies larger than the configured limit return 413, rate limits return 429, missing accounts/database return 503, and non-owned reports return 404. `UNKNOWN` is a valid scan verdict and is not equivalent to `SAFE`.

## Current limits

The in-process rate counters are per instance; they are not a shared multi-instance limiter. Mongo-backed history, admin, login, and PDF behavior need a real test database before deployment. Password reset and email verification are not implemented because no email provider/verified sender is configured. See `TEST_REPORT.md` for test status.
