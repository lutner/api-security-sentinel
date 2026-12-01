"""SEC-001 HTTP API and supported loopback launcher."""

from contextlib import asynccontextmanager
from time import monotonic
from typing import Annotated, Literal
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, StringConstraints
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import MutableHeaders
from starlette.middleware.trustedhost import TrustedHostMiddleware

from lab.security import TOKEN_LIFETIME, Account, Security
from lab.store import Document, DocumentStore

BODY_LIMIT = 65536
LOGIN_BURST = 5
LOGIN_INTERVAL = 5.0
bearer = HTTPBearer(auto_error=False)


class Login(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    username: Annotated[str, StringConstraints(min_length=1, max_length=32)]
    password: Annotated[str, StringConstraints(min_length=1, max_length=128)]


class NewDocument(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    title: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]
    body: Annotated[str, StringConstraints(max_length=10000)]


class UserResponse(BaseModel):
    username: str
    role: Literal["user", "admin"]


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int = TOKEN_LIFETIME


def authentication_required() -> HTTPException:
    return HTTPException(401, "Authentication failed", headers={"WWW-Authenticate": "Bearer"})


def current_account(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> Account:
    if credentials is not None:
        account = request.app.state.security.resolve_token(credentials.credentials)
        if account is not None:
            return account
    raise authentication_required()


def administrator(account: Annotated[Account, Depends(current_account)]) -> Account:
    if account.role != "admin":
        raise HTTPException(403, "Administrator access required")
    return account


Current = Annotated[Account, Depends(current_account)]


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.security = Security()
    app.state.documents = DocumentStore()
    app.state.login_budget = float(LOGIN_BURST)
    app.state.last_login_check = monotonic()
    yield


class RequestLimits:
    """Bound bytes read before FastAPI parses a request body."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request = Request(scope, receive)
        if request.method == "POST" and request.url.path in {"/auth/login", "/documents"}:
            media_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
            if media_type != "application/json":
                await JSONResponse({"detail": "JSON required"}, 415)(scope, receive, send)
                return

            body = bytearray()
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                chunk = message.get("body", b"")
                if len(body) + len(chunk) > BODY_LIMIT:
                    await JSONResponse({"detail": "Request body too large"}, 413)(scope, receive, send)
                    return
                body.extend(chunk)
                if not message.get("more_body", False):
                    break

            replayed = False

            async def replay():
                nonlocal replayed
                if replayed:
                    return await receive()
                replayed = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}

            await self.app(scope, replay, send)
            return
        await self.app(scope, receive, send)


class PreventCaching:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        async def send_with_cache_control(message):
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message)["Cache-Control"] = "no-store"
            await send(message)

        await self.app(scope, receive, send_with_cache_control)


def create_app() -> FastAPI:
    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.router.redirect_slashes = False
    app.add_middleware(RequestLimits)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    app.add_middleware(PreventCaching)

    @app.exception_handler(RequestValidationError)
    async def invalid_input(request: Request, exc: RequestValidationError):
        return JSONResponse({"detail": "Invalid request"}, status_code=422)

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.post("/auth/login")
    async def login(data: Login, request: Request) -> TokenResponse:
        state = request.app.state
        now = monotonic()
        state.login_budget = min(
            LOGIN_BURST, state.login_budget + (now - state.last_login_check) / LOGIN_INTERVAL
        )
        state.last_login_check = now
        if state.login_budget < 1:
            raise HTTPException(429, "Too many login attempts", headers={"Retry-After": str(int(LOGIN_INTERVAL))})
        state.login_budget -= 1
        account = await run_in_threadpool(state.security.authenticate, data.username, data.password)
        if account is None:
            raise authentication_required()
        return TokenResponse(access_token=state.security.issue_token(account))

    @app.get("/users/me", response_model=UserResponse)
    def me(account: Current):
        return account

    @app.get("/documents")
    def list_documents(
        request: Request, account: Current,
        offset: Annotated[int, Query(ge=0, le=300)] = 0,
        limit: Annotated[int, Query(ge=1, le=50)] = 20,
    ) -> list[Document]:
        return request.app.state.documents.list_visible(account.username, account.role == "admin", offset, limit)

    @app.get("/documents/{id}")
    def get_document(id: UUID, request: Request, account: Current) -> Document:
        document = request.app.state.documents.get_visible(id, account.username, account.role == "admin")
        if document is None:
            raise HTTPException(404, "Document not found")
        return document

    @app.post("/documents", status_code=201)
    def create_document(data: NewDocument, request: Request, response: Response, account: Current) -> Document:
        document = request.app.state.documents.create(account.username, data.title, data.body)
        if document is None:
            raise HTTPException(409, "Document quota reached")
        response.headers["Location"] = f"/documents/{document.id}"
        return document

    @app.delete("/documents/{id}", status_code=204)
    def delete_document(id: UUID, request: Request, account: Current) -> Response:
        if not request.app.state.documents.delete_owned(id, account.username):
            raise HTTPException(404, "Document not found")
        return Response(status_code=204)

    @app.get("/admin/users", response_model=list[UserResponse])
    def list_users(request: Request, _: Annotated[Account, Depends(administrator)]):
        return list(request.app.state.security.accounts.values())

    return app


def main() -> None:
    import uvicorn

    uvicorn.run(
        create_app(), host="127.0.0.1", port=8000, workers=1, proxy_headers=False,
        limit_concurrency=32, access_log=False,
    )


if __name__ == "__main__":
    main()
