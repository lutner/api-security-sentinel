"""Runtime credentials, password verification, and signed access tokens."""

import base64
import binascii
import os
import secrets
from dataclasses import dataclass
from threading import Lock
from time import time
from types import MappingProxyType
from typing import Mapping

import jwt
from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError

TOKEN_LIFETIME = 600
ISSUER = "api-security-sentinel"
AUDIENCE = "sec-001"
ACCOUNTS = (
    ("alice", "user", "SEC001_ALICE_PASSWORD"),
    ("bob", "user", "SEC001_BOB_PASSWORD"),
    ("admin", "admin", "SEC001_ADMIN_PASSWORD"),
)


@dataclass(frozen=True)
class Account:
    username: str
    role: str


class Security:
    def __init__(self) -> None:
        try:
            self._key = base64.b64decode(os.environ.get("SEC001_JWT_KEY", ""), validate=True)
        except (ValueError, binascii.Error):
            raise RuntimeError("SEC001_JWT_KEY must be base64-encoded") from None
        if len(self._key) < 32:
            raise RuntimeError("SEC001_JWT_KEY must encode at least 32 bytes")

        passwords = [os.environ.get(variable, "") for _, _, variable in ACCOUNTS]
        if len(set(passwords)) != len(ACCOUNTS) or any(
            not 16 <= len(password) <= 128 for password in passwords
        ):
            raise RuntimeError("Provision three distinct SEC001 passwords of 16–128 characters")

        self.accounts: Mapping[str, Account] = MappingProxyType(
            {name: Account(name, role) for name, role, _ in ACCOUNTS}
        )
        self._hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4, type=Type.ID)
        self._hashes = {
            account[0]: self._hasher.hash(password)
            for account, password in zip(ACCOUNTS, passwords, strict=True)
        }
        self._dummy_hash = self._hasher.hash(secrets.token_bytes(32))
        self._verification_slot = Lock()

    def authenticate(self, username: str, password: str) -> Account | None:
        with self._verification_slot:
            try:
                self._hasher.verify(self._hashes.get(username, self._dummy_hash), password)
            except VerifyMismatchError:
                return None
        return self.accounts.get(username)

    def issue_token(self, account: Account) -> str:
        now = int(time())
        return jwt.encode(
            {"sub": account.username, "iss": ISSUER, "aud": AUDIENCE,
             "iat": now, "exp": now + TOKEN_LIFETIME},
            self._key,
            algorithm="HS256",
        )

    def resolve_token(self, token: str) -> Account | None:
        if len(token) > 2048:
            return None
        try:
            claims = jwt.decode(
                token, self._key, algorithms=["HS256"], issuer=ISSUER, audience=AUDIENCE,
                options={"require": ["sub", "iss", "aud", "iat", "exp"], "strict_aud": True},
            )
        except (jwt.InvalidTokenError, OverflowError, TypeError, ValueError):
            return None
        issued, expires = claims["iat"], claims["exp"]
        if type(issued) is not int or type(expires) is not int:
            return None
        if not 0 < expires - issued <= TOKEN_LIFETIME or not isinstance(claims["sub"], str):
            return None
        return self.accounts.get(claims["sub"])
