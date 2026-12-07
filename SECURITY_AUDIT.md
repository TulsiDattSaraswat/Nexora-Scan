# Nexora security review

Review date: 2026-12-01

## Prioritized findings

| Priority | Finding | Status |
| --- | --- | --- |
| Critical | `proxy-addr` was below the patched release and had an IP-spoofing advisory (GHSA-jqcg-44mw-7w3h). | Fixed with a compatible lockfile update; `npm audit` now reports zero vulnerabilities. Installed version: 2.0.8. |
| High | Proxy trust defaulted to one hop, which could let forwarded-IP headers affect rate limits when the app was directly exposed. | Fixed. `TRUST_PROXY` now defaults to disabled; numeric strings are parsed as numbers. |
| High | Browser JWTs were persisted in `localStorage`, where injected page scripts could read them. | Improved. Browser sessions use an HttpOnly cookie and double-submit CSRF token; the browser no longer saves JWTs to local storage. A bearer token remains in memory for the current login and is still returned for API-client compatibility. Existing users must sign in again after updating. |
| High | Duplicate-email registration returned a different response and could reveal whether an address was registered. | Fixed. Valid registration attempts return the same HTTP 202 message; users sign in after registration. |
| Medium | Static UI only had SAFE/DANGER result states and showed service failures in a danger-styled card. | Fixed. ML borderline and lower-risk findings can be SUSPICIOUS; API/network failures are shown as UNKNOWN. |
| Medium | Image checks accepted some shallow structures, did not check PNG CRCs, and ignored small data appended after JPEG/PNG endings. | Improved with full-file SVG active-content checks, JPEG segment/frame/scan validation, PNG chunk CRC/dimension checks, and detection of any data after JPEG/PNG endings. The scanner is still not an antivirus engine. |
| Medium | One process could parse many large image bodies at once. | Improved. Image request-body parsing is capped at four concurrent requests per app instance, in addition to a 10 MB image limit and existing request-rate limits. |
| Medium | Unescaped browser history fields could become markup if local storage was modified. | Fixed by validating stored history values and escaping rendered text. |
| Medium | Registration and login limits are stored in process memory. | Still limited to one instance. Use a gateway or shared Redis store for multiple instances. |

## API access review

| Endpoint | Access and checks |
| --- | --- |
| `GET /api/health`, `/api/health/live`, `/api/health/ready` | Public status/model/engine configuration and liveness/readiness; no secrets are returned. |
| `POST /api/scan-url` | Public scan with optional bearer/cookie session; URL validation, 90 requests per 10 minutes per IP. |
| `POST /api/scan-image` | Public scan with optional session; canonical Base64 and size checks, actual signature/structure checks and optional ClamAV INSTREAM, 20 requests per 10 minutes and four concurrent parsed image requests per instance. |
| `POST /api/scan-urls-batch` | Public scan with optional session; validates the whole list, maximum 20 URLs, 90 requests per 10 minutes per IP. |
| `GET /api/auth/status`, `GET /api/auth/csrf` | Public status/CSRF bootstrap. The CSRF route returns a token only when a valid session cookie is present. |
| `POST /api/auth/register`, `POST /api/auth/login` | Public; field/password validation and 15 requests per 15 minutes per IP. Login uses a generic incorrect-email/password response. Registration responses do not disclose whether the email already existed. |
| `POST /api/auth/logout` | Clears the session and CSRF cookies. |
| `GET /api/auth/me`, `GET /api/scans`, `GET /api/analytics` | Authenticated; account data is scoped to the current database user. |
| `GET /api/scans/:id/report.pdf`, `DELETE /api/scans/:id` | Authenticated and scoped by both scan ID and current user; non-owned scans return 404. |
| `GET /api/admin/overview`, `GET /api/admin/users`, `PATCH /api/admin/users/:id/role` | Authenticated administrator only; role values are validated and role changes are server-side. |

All API routes use JSON parsing capped at 15 MB, client-safe error messages, exact-origin CORS, and no-store/security headers. Cookies use `HttpOnly`, `Secure` in production, `SameSite=None` for production cross-site HTTPS deployments (configurable), and a CSRF header for cookie-authenticated state changes. Bearer-token clients remain supported. MongoDB queries use fixed filter objects and Mongoose models; no request field is used as a MongoDB operator.

## Changes in the current hardening pass

- Production startup validates secret length, MongoDB URI scheme, exact HTTPS CORS origins, port and ClamAV configuration. Missing, invalid or stale ML model files now fail startup instead of silently creating a synthetic bootstrap model.
- Added `/api/health/live` and `/api/health/ready`. Production readiness requires a loaded model, configured/reachable MongoDB, and configured ClamAV. ClamAV reachability still has to be checked by real scan traffic; configured is not the same as healthy.
- Added server-generated `X-Request-ID` and structured request logs with method, endpoint, status, duration, verdict and scanner status. Request bodies, query values, credentials, tokens and image bytes are excluded.
- Image scans call ClamAV when configured. Malware matches become DANGER; ClamAV timeout/outage/unconfigured status makes an otherwise SAFE image UNKNOWN. The `UNKNOWN` verdict and antivirus status/version metadata are saved for reports.
- Scan history uses an account-scoped keyset cursor and exposes `nextCursor`; PDF reports include scan/report identifiers, ML model version and image antivirus metadata.
- Added API, ClamAV, deployment, and backup/restore documentation. Backup and restore instructions were not executed.

## SSRF and threat intelligence

The local scanner does not fetch user-submitted URLs, resolve redirect destinations, or connect to user-provided hosts. Optional Web Risk checks contact a fixed Google API endpoint only after the user enables that option. A provider timeout or failure is represented as unavailable and does not lower the local scan result. Shortener destinations are not resolved and receive a SUSPICIOUS warning.

## Remaining security limits

- Rate limits and image concurrency limits are per process. They do not coordinate across replicas.
- Account, PDF, and database-backed behavior was not integration-tested because no MongoDB test service or connection was configured.
- Cross-browser testing was blocked: Chrome and Edge were not available in this environment; the available Firefox command was only a Windows app alias and no browser session was run.
- A 100-request unit burst tested middleware behavior, not 100 real HTTP uploads or production memory/CPU load.
- Static hosting must separately set a suitable Content Security Policy and HTTPS headers; the Node API cannot control headers on a separately hosted static frontend.
- Password protection includes bcrypt, a 10–72 byte password range, generic login failures, and IP rate limits. It does not include shared-store/account-level lockout or verified email ownership.
- Password reset and email verification are not implemented because there is no configured email delivery service. Logout now requires CSRF for cookie sessions and increments a per-user token version to invalidate active JWTs; database availability is required to revoke a token.
- ClamAV support speaks INSTREAM and requests VERSION, but this environment only tested a mock daemon. Uploaded images are not decoded with a hardened raster library and pixel/decompression-bomb limits are not implemented.
- Redis/shared rate limiting, cross-instance coordination, per-account throttling, and per-instance queue metrics are not implemented.
- Environment validation checks required values and selected formats; it does not prove secret entropy, database permissions, DNS/network isolation, TLS certificates, or secret-manager handling.
- `SAFE` means no enough signals crossed the configured threshold. It is not a claim that a URL or image is malware-free.
- Image checks do not decode every format with a hardened media library or replace sandboxed malware analysis. ClamAV is optional locally and must be configured in production.

## Compatibility notes

- Registration now returns HTTP 202 with a generic message for both new and already-used addresses; the user signs in afterward.
- Browser sessions move from persistent local storage to cookies. Updating clears the old browser token and requires a fresh sign-in; MongoDB users and scan history are preserved.
- The scan schema accepts `UNKNOWN` in addition to `SAFE`, `SUSPICIOUS`, and `DANGER`; existing records remain valid. Image scans without a functioning ClamAV check may now be saved as `UNKNOWN` rather than `SAFE`.

## Production decision

This repository is improved but is **not production approved**. See `TEST_REPORT.md` for current test results, including two sandbox-blocked local HTTP checks. MongoDB integration, a real ClamAV service, email workflows, Redis-backed rate limiting, cross-browser automation, staging load tests, deployment security headers, and backup restoration still need verification.
