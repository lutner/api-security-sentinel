# SEC-001 architecture

`lab.main:create_app` builds the FastAPI application. Its lifespan validates runtime configuration, hashes the account passwords, and seeds a document for each regular user. Each app instance has independent state. `lab.main:main` launches one Uvicorn worker on `127.0.0.1:8000`, disables proxy-header trust and access logging, and limits connection/task concurrency. The app allows the `localhost` and `127.0.0.1` Host values and disables served API documentation.

`lab.security:Security` provisions Alice and Bob as regular users and Admin as the administrator. The three passwords must be distinct and 16–128 characters long. Argon2id uses random salts, 64 MiB per verification, three iterations, and parallelism four. Verification runs off the event loop and one verification runs at a time. Unknown accounts use a dummy hash and the same credential failure response. The login route uses one process-wide token bucket with a burst of five and a refill of one attempt every five seconds.

`Security.issue_token` signs HS256 access tokens with a key that must decode from base64 to at least 32 bytes. `Security.resolve_token` verifies the signature, pins the algorithm, validates issuer and audience, requires subject and integer issuance and expiry timestamps, and enforces a ten-minute maximum lifetime. The subject identifies a fixed synthetic account. `lab.main:current_account` resolves that account and `lab.main:administrator` checks its server-side role.

`lab.store:DocumentStore` owns the in-memory state. It filters regular-user results before pagination, permits administrator reads across accounts, and derives new document ownership from the authenticated account. A lock protects creation and deletion, including quota or ownership checks. Every deletion requires ownership. The per-account quota is 100 documents, including seed records. Pages default to 20 results and allow up to 50. Document responses contain ID, owner, title, and body.

`lab.main:RequestLimits` enforces JSON media type and a 64 KiB received-body limit on both write routes with bodies. Request models reject extra fields and apply strict text validation. Document IDs must be UUIDs. The validation handler emits a generic 422 response. Authentication errors use 401 with a Bearer challenge. Non-administrators receive 403 from the administrator endpoint, and inaccessible documents use the same 404 as missing documents. Responses carry `Cache-Control: no-store`.

## SEC-001B design decisions

- **Document ownership.** Creation assigns the authenticated account as owner. Regular users can list and read only their own documents. Administrators may list and read across owners. Deletion requires ownership for every role. Inaccessible and missing documents return the same 404.
- **Generated API documentation.** Swagger UI, its OAuth redirect, ReDoc, and the served OpenAPI schema are intentionally disabled. The [static route contract](#api-routes) documents the supported endpoints.
- **Accepted lab limitations.** One shared login bucket limits verification work for the process. A local caller can temporarily delay everyone else's login. The lab has no durable application audit trail, so it cannot support workflows that require retained attribution.

## SEC-002 assessment engine

`engine.client` uses HTTPX to send a single credential-free `GET /health` to the running laboratory. Configuration must exactly match `http://127.0.0.1:8000`, and the resolved health URL is checked before sending. The client disables redirects and environment-derived proxies and applies a finite configurable HTTPX timeout and a 4 KiB health body limit.

`engine.checks` defines response contracts and structured result records. It uses synthetic inputs for offline authentication, authorization, validation, and disclosure checks. `engine.__main__` builds the live JSON report, maps transport failures to `ERROR`, and records offline-only cases as `SKIPPED`. The engine has no imports from the laboratory package. See the [SEC-002 implementation notes](sec-002-implementation.md).

The optional `--read-only` mode allows three additional fixed requests after
health succeeds. It posts a single login for synthetic Alice, then reuses that
bearer token for `GET /users/me` and `GET /documents?limit=1`. The client
compares the exact method and resolved URL against its allowlist. It caps the
health, login, and identity response bodies at 4 KiB and the document response
at 1 MiB. The runner stops at the first failed prerequisite, makes no retries,
and leaves document state untouched.

With `--read-only --include-admin`, the engine uses a separate synthetic
administrator login and sends its bearer token to the exact allowlisted
`GET /admin/users` endpoint. The administrator branch requires a successful
health check and login. An entire run sends at most six requests, including
two login attempts, without retries. Both administrator responses have a
4 KiB body limit. The report mode is `live_read_only_with_admin`.

## API routes

Protected routes use `Authorization: Bearer <access_token>`.

| Method and path | Access and behavior |
|---|---|
| `GET /health` | Public health status |
| `POST /auth/login` | Accepts JSON with `username` and `password`. Returns a bearer token valid for 600 seconds. |
| `GET /users/me` | Current account |
| `GET /documents` | Own documents, or all documents for administrators. Supports `offset` and `limit`. |
| `GET /documents/{id}` | Owner or administrator |
| `POST /documents` | Authenticated. Accepts JSON with `title` and `body`. Returns the document and its location. |
| `DELETE /documents/{id}` | Owner only |
| `GET /admin/users` | Administrator only |
