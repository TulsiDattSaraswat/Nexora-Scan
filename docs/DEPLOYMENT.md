# Deployment checklist

## Required configuration

Set values in the deployment secret manager, not in source control:

- `NODE_ENV=production`
- `PORT` in 1–65535
- `JWT_SECRET` with at least 32 random bytes
- `MONGODB_URI` for a least-privilege database user and dedicated database
- `CORS_ORIGINS` as comma-separated exact HTTPS origins
- `TRUST_PROXY` to the exact number of trusted reverse-proxy hops
- `CLAMAV_HOST` and `CLAMAV_PORT` on a private network
- Optional `COOKIE_SAME_SITE` (`none` for cross-site HTTPS frontend/API cookies)
- Optional `WEBRISK_API_KEY` only when the product operator enables external lookups

At startup the backend rejects missing/invalid production database, secret, origin and ClamAV settings. MongoDB and ClamAV reachability must still be tested separately. Preserve HTTPS at the proxy and set the correct trusted-proxy count; never trust arbitrary client-supplied forwarded headers.

## Release steps

1. Review the commit and lockfile; install with `npm ci`.
2. Run `npm test` and `npm audit` in `backend`.
3. Deploy to staging with a dedicated MongoDB database and private ClamAV service.
4. Verify `/api/health/live`, `/api/health/ready`, cookie flags, exact-origin CORS, scan outcomes, report ownership, and the ClamAV clean/infected/unavailable cases.
5. Run browser tests and representative load tests in the staging environment.
6. Back up MongoDB, deploy, and keep a rollback artifact. Do not apply schema-destructive migrations without an approved recovery point.

Static hosting must separately set HTTPS and security headers. The frontend still uses inline event handlers/styles; prepare and verify a compatible CSP at the CDN before enabling it. API headers do not protect separately hosted HTML.

## Not verified here

No deployment host, production secrets, MongoDB, Redis, real ClamAV, domain, browser automation runtime, or load-test target was provided. This document is a safe setup guide, not evidence that a production deployment was tested.
