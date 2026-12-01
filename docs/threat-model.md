# SEC-001 threat model

The HTTP client is untrusted even on loopback. The app authenticates each protected request, then applies the role or document policy before accessing state. The local operator provisions secrets through the launch environment. The OS account and host are trusted with process memory. The app has no outbound integrations or durable store.

| STRIDE category | Threat | Control and residual risk |
|---|---|---|
| Spoofing | Password guessing, forged tokens, stolen tokens | Argon2id, generic credential errors, shared login throttling, strict JWT verification and short expiry. Stolen bearer tokens remain usable until expiry or key rotation. |
| Tampering | Changing another user's documents or assigning a forged owner | Strict writable fields, server-assigned ownership, and an atomic owner check on deletion. |
| Repudiation | An actor disputes a read or deletion | There is no durable application audit trail. The lab is unsuitable for workflows that require attribution or forensic retention. |
| Information disclosure | Document enumeration, secret reflection, caching, or exposure over the network | Scoped reads, indistinguishable document 404 responses, public user response schemas, generic validation responses, no-store responses, and a fixed loopback launcher. A sufficiently privileged host process can still access local secrets. |
| Denial of service | Hashing, oversized bodies, connection pressure, or store growth | Serialized verification, a shared login limiter, bounded bodies and pagination, document quotas, and a launcher concurrency limit. Local clients can still consume shared capacity. |
| Elevation of privilege | A regular user reaches administrator actions or smuggles a privileged field into input | Authoritative roles from the server-side account store, an explicit admin dependency, and request schemas that reject extra fields. Administrators still need ownership to delete. |
