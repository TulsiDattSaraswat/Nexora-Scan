# Nexora

Nexora combines URL heuristics, a bundled logistic-regression model, image structure checks, optional Google Web Risk lookups, optional ClamAV scanning, user accounts and scan reports. It is a security aid, not a guarantee that a site or file is safe.

## Start locally

Requires Node.js 18 or newer. From the project folder:

```bat
cd backend
npm ci
npm start
```

Open a second terminal:

```bat
cd frontend
npx serve . -l 5500
```

Open `http://localhost:5500`. Sign in or register from the new `frontend/account.html` page; the scanner page now stays focused on scanning. Local image checks without ClamAV return `UNKNOWN` when no other risk is detected; configure ClamAV using [ClamAV setup](docs/CLAMAV.md) to get an antivirus result. Account history and reports also need MongoDB and a strong `JWT_SECRET`. Copy `backend/.env.example` to `backend/.env`; never commit real secrets.

## Production configuration

Production startup requires `JWT_SECRET` (at least 32 bytes), `MONGODB_URI`, exact HTTPS `CORS_ORIGINS`, `CLAMAV_HOST`, and valid `CLAMAV_PORT`. Set `TRUST_PROXY` to the actual trusted proxy hop count. Serve the frontend and API over HTTPS, keep the ClamAV service on a private isolated network, and configure static-host security headers. See [deployment](docs/DEPLOYMENT.md), [API reference](docs/API.md), and [database backup and restore](docs/BACKUP_RESTORE.md).

The Node API sets security headers and structured request IDs/logs. The static frontend currently uses inline handlers/styles, so its CSP must be planned with the hosting setup; do not copy a strict policy that breaks the interface or add `unsafe-eval`.

## What the checks mean

- `SAFE`: configured checks did not find enough risk signals. It does not guarantee safety.
- `SUSPICIOUS`: review the reported signals.
- `DANGER`: strong risk signals or a malware signature were detected.
- `UNKNOWN`: a required check could not finish. Do not treat it as cleared.

The URL scanner does not fetch submitted URLs. The image scanner checks signatures and structure and can ask a configured ClamAV daemon to scan bytes. Without ClamAV, a valid image is not automatically reported as safe. Image checks still do not replace sandboxing or a full antivirus service.

## Tests and reports

From `backend`, run `npm test` and `npm audit`. Read [TEST_REPORT.md](TEST_REPORT.md), [SECURITY_AUDIT.md](SECURITY_AUDIT.md), and [ML_EVALUATION.md](ML_EVALUATION.md). The model was not retrained: its existing holdout metrics are recorded in the evaluation report, and the training CSV is not bundled.

The project is **not production approved** yet. Real MongoDB, Redis/shared rate limiting, a running ClamAV daemon, email delivery, browser automation, live HTTP load testing, deployment and backup restoration still require environment-specific verification. Current test status is in `TEST_REPORT.md`.
