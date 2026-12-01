# API Security Sentinel

SEC-001 is a local FastAPI security laboratory with three synthetic accounts, signed bearer tokens, and in-memory documents. It is intended for use on a trusted development host with synthetic data.

## Install and start

The checked requirements use Python 3.14. From the repository root, after dependency installation is approved:

```sh
python3.14 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

Generate fresh credentials for each lab session. The following commands work in Bash and Zsh. Keep the values in the launching shell or supply them from a local secret manager.

```sh
export SEC001_JWT_KEY="$(.venv/bin/python -c 'import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())')"
for account in ALICE BOB ADMIN; do
  export "SEC001_${account}_PASSWORD=$(.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(24))')"
done
.venv/bin/python -m lab.main
```

The supported launcher binds to `http://127.0.0.1:8000`. Use a local HTTP client and set `Authorization: Bearer <access_token>` on protected requests. The usernames are `alice`, `bob`, and `admin`. Restarting resets documents and login throttling. Generate a fresh signing key on restart when you want to invalidate previously issued tokens.

| Method and path | Access |
|---|---|
| `GET /health` | Public health status |
| `POST /auth/login` | JSON with `username` and `password`. Returns a bearer token valid for 600 seconds. |
| `GET /users/me` | Current account |
| `GET /documents` | Own documents, or all documents for administrators. Supports `offset` and `limit`. |
| `GET /documents/{id}` | Owner or administrator |
| `POST /documents` | Authenticated. JSON with `title` and `body`. Returns the document and its location. |
| `DELETE /documents/{id}` | Owner only |
| `GET /admin/users` | Administrator only |

Run the automated suite from the repository root with `.venv/bin/python -m pytest -q`. Test credentials are generated in fixtures and requests stay in process.

See [architecture](docs/architecture.md), [threat model](docs/threat-model.md), [test plan](docs/test-plan.md), and [security scope](SECURITY.md).
