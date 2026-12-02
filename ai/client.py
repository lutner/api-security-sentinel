"""HTTP transport for the installed loopback Ollama model."""

import json
from math import isfinite
import re

import httpx

ORIGIN = "http://127.0.0.1:11434"
MODEL = "qwen3:4b"
OPTIONS = {"temperature": 0, "num_predict": 192, "seed": 42}
MAX_RESPONSE_BYTES = 1_048_576


class InvalidResponse(ValueError):
    """Ollama returned an unusable response."""


class ExecutionError(RuntimeError):
    """The request or model setup failed."""


def parse_json(raw: str | bytes) -> object:
    def unique_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise InvalidResponse("invalid_json")
            result[key] = value
        return result

    def reject_constant(_value):
        raise InvalidResponse("invalid_json")

    try:
        return json.loads(raw, object_pairs_hook=unique_keys, parse_constant=reject_constant)
    except (ValueError, RecursionError) as error:
        raise InvalidResponse("invalid_json") from error


class OllamaClient:
    def __init__(self, timeout: float = 120, *, transport: httpx.BaseTransport | None = None):
        if not isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be positive and finite")
        self.timeout = timeout
        self._http = httpx.Client(
            base_url=ORIGIN, timeout=timeout, trust_env=False,
            follow_redirects=False, transport=transport,
            headers={"Accept-Encoding": "identity"},
        )

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self._http.close()

    def _request(self, method: str, path: str, **kwargs) -> dict:
        try:
            with self._http.stream(method, path, **kwargs) as response:
                response.raise_for_status()
                raw = bytearray()
                for chunk in response.iter_bytes(chunk_size=8192):
                    if len(raw) + len(chunk) > MAX_RESPONSE_BYTES:
                        raise InvalidResponse("response_too_large")
                    raw.extend(chunk)
        except httpx.TimeoutException as error:
            raise ExecutionError("timeout") from error
        except httpx.HTTPStatusError as error:
            raise ExecutionError("http_status") from error
        except httpx.RequestError as error:
            raise ExecutionError("service_unavailable") from error
        result = parse_json(bytes(raw))
        if not isinstance(result, dict):
            raise InvalidResponse("invalid_envelope")
        return result

    def model_metadata(self) -> dict[str, str]:
        result = self._request("GET", "/api/tags")
        models = result.get("models")
        if not isinstance(models, list):
            raise InvalidResponse("invalid_model_metadata")
        for model in models:
            if not isinstance(model, dict) or model.get("name") != MODEL:
                continue
            digest = model.get("digest")
            if not isinstance(digest, str) or re.fullmatch(r"[a-f0-9]{64}", digest) is None:
                raise InvalidResponse("invalid_model_digest")
            details = model.get("details")
            quantization = details.get("quantization_level") if isinstance(details, dict) else None
            if quantization != "Q4_K_M":
                raise ExecutionError("unexpected_quantization")
            return {"identifier": MODEL, "digest": digest, "quantization": quantization}
        raise ExecutionError("model_not_installed")

    def complete(self, messages: list[dict[str, str]], schema: dict) -> str:
        result = self._request("POST", "/api/chat", json={
            "model": MODEL, "messages": messages, "format": schema, "options": OPTIONS,
            "stream": False, "think": False,
        })
        if result.get("done_reason") == "length":
            raise InvalidResponse("output_token_limit")
        message = result.get("message")
        if (
            result.get("done") is not True or result.get("model") != MODEL
            or not isinstance(message, dict) or message.get("role") != "assistant"
            or message.get("tool_calls") or not isinstance(message.get("content"), str)
        ):
            raise InvalidResponse("invalid_envelope")
        return message["content"]
