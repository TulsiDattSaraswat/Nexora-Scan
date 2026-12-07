# Nexora

Nexora is a static web interface and Node.js API that highlights suspicious URL and image-file signals. URL checks combine hand-written rules with a local logistic-regression model. Image checks inspect signatures, basic file structure, selected metadata, and active SVG content.

## Important limitations

- A `SAFE` result means the checks did not find enough suspicious signals. It is not proof a URL or file is safe.
- A `DANGER` result is an automated warning. Verify the URL through a trusted channel before acting on it.
- Image checks are heuristics, not a complete malware scanner or reliable steganography detector.
- URL and image content is not fetched from the internet. Shortened URL destinations are not resolved.
- CORS restricts browser access by origin; it does not authenticate callers or protect a publicly exposed API from scripts and command-line clients.

## Requirements and local run

Sign in, registration, account analytics, saved scans, and admin tools are on `account.html`. The scanner page has a navigation link to that separate page.

Use Node.js 18 or newer.

Start the backend in one terminal:

```bat
cd backend
npm install
npm start
```

In a second terminal, serve the frontend:

```bat
cd frontend
npx serve . -l 5500
```

Open `http://localhost:5500`. The frontend connects to the backend at `http://localhost:3000`. If you change the frontend port or host, add its exact origin to `CORS_ORIGINS` in `backend/.env` and restart the backend. Start from `backend/.env.example` when creating that file. Do not commit `.env`.

If port 3000 is already occupied, stop the other backend with Ctrl+C or set `PORT` to a free port and update `window.PIXSAFE_API_BASE` in the frontend.

## API reference

All request bodies use JSON.

| Method and path | Request body | Purpose |
| --- | --- | --- |
| `GET /api/health`, `/api/health/live`, `/api/health/ready` | — | Service status, liveness, and readiness |
| `POST /api/scan-url` | `{ "url": "https://example.com" }` | Scan one HTTP(S) URL or domain |
| `POST /api/scan-image` | `{ "fileName": "photo.png", "fileSize": 1234, "base64Image": "...", "mimeType": "image/png" }` | Inspect actual image bytes (required), at most 10 MB |
| `POST /api/scan-urls-batch` | `{ "urls": ["https://example.com"] }` | Scan up to 20 URLs |

Successful URL and image responses include a verdict (`SAFE`, `SUSPICIOUS`, `DANGER`, or `UNKNOWN`), score, reasons, and timestamp. URL responses also include the ML probability and contributing signals. Images require ClamAV to be configured and available before an otherwise low-risk result can be called `SAFE`; otherwise Nexora returns `UNKNOWN`. A backend/network failure is also shown as `UNKNOWN`. Invalid input returns JSON with HTTP 400; oversized requests return 413; unknown routes return 404; disallowed browser origins return 403.

## Accounts, history, analytics, reports, and admin

Accounts and MongoDB features are optional locally. Add a MongoDB connection string and a random JWT secret of at least 32 bytes to `backend/.env` using `.env.example`. Restart the backend. The scanner page then offers account creation and sign-in. Passwords are hashed with bcrypt; sessions use an eight-hour JWT in an HttpOnly cookie with a double-submit CSRF token. The API continues to return a bearer token for existing non-browser clients; the browser keeps that token only in memory and uses the cookie session after a page reload. Each account can view its own cursor-paginated saved scan history, 30-day scan chart, and download PDFs. A scan is saved to the server only for a signed-in user. Guests keep the small browser-only history.

Registration returns the same HTTP 202 confirmation whether an address is new or already registered, to reduce account discovery. After creating an account, sign in separately. The browser removes any legacy PixSafe token from local storage; users need to sign in again. This does not delete database users or scan history.

Provision the first administrator from the backend folder. Set `ADMIN_BOOTSTRAP_PASSWORD` in `.env`, then run:

```bat
npm run admin:create -- admin@example.com
```

The command creates or promotes that account to admin. Sign in with the email and password. Admin accounts see aggregate counts and user roles on the scanner page. Protect the database and `.env`; never commit real credentials. Use HTTPS in deployment. For a frontend on another site, set `COOKIE_SAME_SITE=none`, configure its exact origin in `CORS_ORIGINS`, and serve both frontend and API over HTTPS.

## Optional threat reputation

Set `WEBRISK_API_KEY` in the backend environment to enable Google Cloud Web Risk lookup. A user must check the external lookup option for each URL scan. The entered URL is sent to Google for reputation checking; results are cached according to the provider's expiry where available. Lookup failures are shown as unavailable and do not change the local result. Review [Web Risk documentation](https://docs.cloud.google.com/web-risk/docs/lookup-api) and [pricing](https://cloud.google.com/web-risk/pricing) before enabling it. The app does not look up URLs without the user's opt-in.

## CORS configuration

The default allowed origins are `http://localhost:5500`, `http://127.0.0.1:5500`, and ports 5501 on those hosts. Set `CORS_ORIGINS` to a comma-separated list of exact origins for deployment, for example:

```env
CORS_ORIGINS=https://your-frontend.example,https://www.your-frontend.example
```

Do not use `*` for a public deployment. CORS is a browser policy, not API authentication.

`TRUST_PROXY` defaults to `0` (proxy headers are not trusted). Set it to the exact number of trusted reverse-proxy hops at your host. The API adds `nosniff`, frame, referrer, permissions, HSTS-on-HTTPS, and no-store headers. CORS allows only exact configured browser origins and includes credentials for cookie sessions.

Rate limits use bounded in-memory counters per backend instance: 90 URL/batch requests and 20 image requests per 10 minutes, plus 15 login/registration requests per 15 minutes per IP. Image request parsing is capped at four simultaneous uploads per instance. These limits do not coordinate across instances; use a shared gateway or Redis-backed limiter in a multi-instance deployment.

## Tests

Run from `backend`:

```bat
npm test
```

The Node test suite covers URL normalization and phishing examples, model metadata and fusion, domain-separated holdouts, image signatures and structures, PNG checksums, polyglots, SVG active content, API input validation, cookies/CSRF, ownership checks, rate limits, concurrency guards, error handling, and frontend markup behavior. See `backend/test/` and `TEST_REPORT.md`.

## Model training and evaluation

The bundled model metadata records `pixsafe-training.csv` as its source and an 80/20 registrable-domain-separated holdout. The raw training CSV is not included in this project folder, so this update did not retrain the model. See `ML_EVALUATION.md` for the reported metrics and what could not be independently measured.

The bundled holdout has 2,821 URLs across 2,402 domains. The classifier reports accuracy 0.8263, precision 0.8718, recall 0.7706, and F1 0.8181 (TP 1,102, FP 162, TN 1,229, FN 328). These figures are the existing bundled-model results, not new results from this update. They are not guarantees of live performance; feed labels, time, and traffic mix can affect them.

To retrain with newer data, prepare CSVs downloaded from [PhishTank](https://phishtank.org/developer_info.php) and [Tranco](https://tranco-list.eu/), then run:

```bat
node ml/prepare-training-data.js path/to/online-valid.csv path/to/top-1m.csv ml/phishtank-tranco.csv
npm run train -- --csv ml/phishtank-tranco.csv
```

The preparation step keeps up to five phishing URLs per registrable domain and adds benign URL path variants. Training reports precision, recall, F1, and confusion counts for both ML and rules on the same domain-separated holdout. Keep raw source data and its download date in research records; do not bundle downloaded feeds with the app.

## Project layout

- `backend/server.js` — API routes, URL rules, image checks, CORS, and request validation
- `backend/ml/` — feature extraction, classifier, trainer, and bundled model
- `backend/test/` — scanner, ML, frontend, and API regression tests
- `frontend/` — static pages, styles, and browser-side API client
- `TEST_REPORT.md` — actual test/dependency checks and blocked environments
- `SECURITY_AUDIT.md` — endpoint review, fixes, and remaining risks
- `ML_EVALUATION.md` — bundled model metrics and evaluation limits
