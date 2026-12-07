# ClamAV integration

Nexora speaks the ClamAV daemon `INSTREAM` protocol over TCP without invoking a shell or writing uploaded bytes to disk. Configure `CLAMAV_HOST` and `CLAMAV_PORT` in the backend environment. Startup validates these settings; production startup requires the scanner host. The scan request is bounded by the existing 10 MB image limit and 15 second daemon timeout. A malware signature returns `DANGER`. A timeout, unavailable daemon, or missing configuration returns `UNKNOWN` when local checks did not already find a stronger finding.

The API and PDF record the engine name, scan status, engine version and signature database version when the daemon supports `VERSION`. Unknown version fields remain `null`; Nexora does not guess or invent scanner metadata.

## Isolation requirements

Run ClamAV as a separately managed service/container with current signature updates. Bind it only to a private application network and allow inbound connections only from the Nexora backend. Do not expose port 3310 to the public internet. Run the scanner with least privilege, read-only application mounts, no access to user data or internal services, and outbound network access limited to its signature update mechanism. The application-side client uses only the administrator-supplied host and port; it does not derive scanner destinations from user uploads.

No ClamAV daemon was available in this workspace. The protocol and verdict mapping were tested with a local mock socket, not a real engine. Production engine/version/signature behavior remains **BLOCKED** pending a controlled daemon test.

## Operations

Check `GET /api/health` for whether ClamAV is configured and `GET /api/health/ready` for production readiness. Configuration status is not proof the daemon is reachable. A scan outage produces `UNKNOWN`, preserving the local heuristic reasons. Monitor ClamAV signature updates and service health separately.
