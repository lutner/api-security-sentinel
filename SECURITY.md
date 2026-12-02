# Security scope

SEC-001 supports direct IPv4 loopback on a trusted development host. Use the supported launcher and synthetic data. Keep the listener off shared interfaces, tunnels, and reverse proxies. Anyone with sufficient access to the host or process can inspect or change its state. Plain HTTP is used for the loopback connection.

Supply the JWT key and account passwords through the launch environment. Generate them with a cryptographically secure random generator, avoid reusing real credentials, and keep secret values out of the repository, shell tracing, and reports. The process environment is visible to sufficiently privileged local processes. If a password or signing key is exposed, stop the lab, generate replacements, and restart. Rotate the signing key to invalidate outstanding tokens.

Access tokens can be replayed until expiry or key rotation. The lab has no per-token revocation, refresh tokens, durable audit trail, or persistent account or document store. The shared login limiter can delay all local users if one user exhausts it. A local process can still contend for connection slots or host resources.

When documenting a finding, include the route, expected behavior, observed status, and a synthetic description. Redact tokens and credentials.

The shared login limiter and absence of durable audit logging are accepted limitations for this isolated lab. See the [SEC-001B finding register](docs/security-review.md) for the controls, verification evidence, and scope of the error response review.

## Reporting vulnerabilities

Use the repository's private vulnerability reporting channel if available. If it is unavailable, contact the maintainer privately before sharing sensitive details. Include the affected version or commit, component, impact, and a minimal description using synthetic data. Keep credentials, bearer tokens, raw logs, and personal information out of public issues and pull requests.

The release scope includes the supported loopback launcher, lab access controls, scoped clients, report sanitization, and offline dashboard. The benchmark and model results describe the recorded synthetic evaluations. See the [final review](docs/sec-008-final-review.md) for verification status and limitations.
