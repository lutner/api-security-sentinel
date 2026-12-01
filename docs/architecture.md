# SEC-001 architecture

`lab.main:create_app` builds the FastAPI application. Its lifespan validates runtime configuration, hashes the account passwords, and seeds a document for each regular user. Each app instance has independent state. `lab.main:main` launches one Uvicorn worker on `127.0.0.1:8000`, disables proxy-header trust and access logging, and limits connection/task concurrency. The app allows the `localhost` and `127.0.0.1` Host values and disables served API documentation.

`lab.security:Security` provisions Alice and Bob as regular users and Admin as the administrator. The three passwords must be distinct and 16–128 characters long. Argon2id uses random salts, 64 MiB per verification, three iterations, and parallelism four. Verification runs off the event loop and one verification runs at a time. Unknown accounts use a dummy hash and the same credential failure response. The login route uses one process-wide token bucket with a burst of five and a refill of one attempt every five seconds.

`Security.issue_token` signs HS256 access tokens with a key that must decode from base64 to at least 32 bytes. `Security.resolve_token` verifies the signature, pins the algorithm, validates issuer and audience, requires subject and integer issuance and expiry timestamps, and enforces a ten-minute maximum lifetime. The subject identifies a fixed synthetic account. `lab.main:current_account` resolves that account and `lab.main:administrator` checks its server-side role.

`lab.store:DocumentStore` owns the in-memory state. It filters regular-user results before pagination, permits administrator reads across accounts, and derives new document ownership from the authenticated account. A lock protects creation and deletion, including quota or ownership checks. Every deletion requires ownership. The per-account quota is 100 documents, including seed records. Pages default to 20 results and allow up to 50. Document responses contain ID, owner, title, and body.

`lab.main:RequestLimits` enforces JSON media type and a 64 KiB received-body limit on both write routes with bodies. Request models reject extra fields and apply strict text validation. Document IDs must be UUIDs. The validation handler emits a generic 422 response. Authentication errors use 401 with a Bearer challenge. Non-administrators receive 403 from the administrator endpoint, and inaccessible documents use the same 404 as missing documents. Responses carry `Cache-Control: no-store`.

## SEC-001B design decisions

- **Document ownership.** Creation assigns the authenticated account as owner. Regular users can list and read only their own documents. Administrators may list and read across owners. Deletion requires ownership for every role. Inaccessible and missing documents return the same 404.
- **Generated API documentation.** Swagger UI, its OAuth redirect, ReDoc, and the served OpenAPI schema are intentionally disabled. The README provides the static route contract.
- **Accepted lab limitations.** One shared login bucket limits verification work for the process. A local caller can temporarily delay everyone else's login. The lab has no durable application audit trail, so it cannot support workflows that require retained attribution.
