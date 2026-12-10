"""Part 2 (Security & Redaction) of DevCheck: secret redaction and BYOK env config."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from typing import Literal, TypedDict

REDACTED: str = "***REDACTED***"

ENV_AI_API_KEY: str = "AI_API_KEY"
ENV_AI_ENDPOINT: str = "AI_ENDPOINT"
ENV_AI_MODEL: str = "AI_MODEL"

REQUIRED_BYOK_ENV_VARS: tuple[str, str, str] = (
    ENV_AI_API_KEY,
    ENV_AI_ENDPOINT,
    ENV_AI_MODEL,
)


class BYOKConfig(TypedDict):
    api_key: str | None
    endpoint: str | None
    model: str | None


class BYOKConfigResult(TypedDict):
    ok: bool
    status: Literal["configured", "missing", "invalid"]
    config: BYOKConfig
    missing: list[str]
    errors: list[str]
    error: str | None


# Compiled patterns for redacting sensitive values while preserving safe log context.
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)

_URL_CREDENTIALS_RE = re.compile(
    r"\b((?:https?|ftp|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?|amqp)://)"
    r"([^:@/\s]+):([^@/\s]+)@"
)

# Quoted Authorization / Proxy-Authorization (e.g. JSON or Python dicts)
_QUOTED_AUTH_HEADER_RE = re.compile(
    r"""(?i)(["']?(?:proxy-)?authorization["']?\s*[:=]\s*["'])([^"'\r\n]+)(["'])"""
)

# Unquoted Authorization header with standard auth scheme
_SCHEME_AUTH_HEADER_RE = re.compile(
    r"""(?i)(\b(?:proxy-)?authorization\s*[:=]\s*)(bearer|basic|token|apikey|api-key)\s+([^\s"'`,;}\]]+)"""
)

# Line-based Authorization header fallback (e.g. Digest or custom scheme)
_LINE_AUTH_HEADER_RE = re.compile(
    r"(?im)^([ \t]*(?:proxy-)?authorization[ \t]*[:=][ \t]*)"
    r"(?!(?:bearer|basic|token|apikey|api-key)[ \t]+\*\*\*REDACTED\*\*\*[ \t]*$)"
    r"(?!\*\*\*REDACTED\*\*\*[ \t]*$)"
    r"(\S[^\r\n]*)$"
)

# Standalone Bearer / Basic authorization tokens anywhere in text
_STANDALONE_BEARER_BASIC_RE = re.compile(
    r"""(?i)\b(bearer|basic)\s+(?:(?=[A-Za-z0-9._~+/=-]*[0-9._+/=-])[A-Za-z0-9._~+/=-]{4,}|[A-Za-z0-9._~+/=-]{12,})"""
)

# Quoted Cookie / Set-Cookie (e.g. JSON or Python dicts)
_QUOTED_COOKIE_RE = re.compile(
    r"""(?i)(["']?(?:set-)?cookie["']?\s*[:=]\s*["'])([^"'\r\n]+)(["'])"""
)

# Unquoted Cookie / Set-Cookie headers
_LINE_COOKIE_RE = re.compile(
    r"(?im)(\b(?:set-)?cookie\s*[:=]\s*)([^\r\n]+)"
)

# Known structured tokens / provider API keys (standalone without label)
_KNOWN_TOKEN_RES: tuple[re.Pattern[str], ...] = (
    # JWT (header.payload.signature)
    re.compile(
        r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
    ),
    # OpenAI / Anthropic / Stripe-style prefixed keys
    re.compile(
        r"\b(?:sk-(?:proj-|ant-api\d*-|live-|test-|svcacct-|admin-)?|pk_(?:live|test)_|rk_(?:live|test)_)[A-Za-z0-9_-]{16,}\b"
    ),
    # Google / Gemini API keys
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    # GitHub tokens
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    # GitLab / Slack / AWS / HuggingFace / Groq / SendGrid / PyPI / npm
    re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:hf|gsk|npm)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bpypi-[A-Za-z0-9_-]{20,}\b"),
)

# Sensitive key names for key=value / key: value matching (bounded prefix to avoid ReDoS)
_SENSITIVE_KEY_NAME = (
    r"(?:[A-Za-z0-9]+[_-]){0,4}"
    r"(?:"
    r"api[_-]?key|apikey|"
    r"secret[_-]?access[_-]?key|access[_-]?key|private[_-]?key|signing[_-]?key|"
    r"secret(?:[_-]?key)?|"
    r"password|passwd|pwd|passphrase|"
    r"token|"
    r"session[_-]?id|sessionid|"
    r"credentials?"
    r")"
)

_QUOTED_KV_RE = re.compile(
    rf"""(?i)(["']?{_SENSITIVE_KEY_NAME}["']?\s*[:=]\s*)(["'])([^"'\r\n]+)(\2)"""
)

_UNQUOTED_KV_RE = re.compile(
    rf"""(?i)(\b{_SENSITIVE_KEY_NAME}\s*[:=]\s*)([^\s"'&,;}}\])<>]+)"""
)

# Strict HTTP(S) endpoint pattern (scheme + host + optional port + optional path/query)
_ENDPOINT_URL_RE = re.compile(
    r"^https?://"
    r"(?:"
    r"\[[0-9A-Fa-f:]+\]"  # IPv6 literal
    r"|[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
    r")"
    r"(?::([0-9]{1,5}))?"
    r"(?:/[^\s]*)?$"
)


def redact_secrets(text: str) -> str:
    """Mask sensitive tokens, API keys, credentials, auth headers, and cookies."""
    if not isinstance(text, str):
        text = str(text)
    if not text:
        return ""

    result = _PEM_PRIVATE_KEY_RE.sub(REDACTED, text)
    result = _URL_CREDENTIALS_RE.sub(rf"\1\2:{REDACTED}@", result)

    result = _QUOTED_AUTH_HEADER_RE.sub(rf"\1{REDACTED}\3", result)
    result = _SCHEME_AUTH_HEADER_RE.sub(rf"\1\2 {REDACTED}", result)
    result = _LINE_AUTH_HEADER_RE.sub(rf"\1{REDACTED}", result)
    result = _STANDALONE_BEARER_BASIC_RE.sub(rf"\1 {REDACTED}", result)

    result = _QUOTED_COOKIE_RE.sub(rf"\1{REDACTED}\3", result)
    result = _LINE_COOKIE_RE.sub(rf"\1{REDACTED}", result)

    for pattern in _KNOWN_TOKEN_RES:
        result = pattern.sub(REDACTED, result)

    result = _QUOTED_KV_RE.sub(rf"\1\2{REDACTED}\4", result)
    result = _UNQUOTED_KV_RE.sub(rf"\1{REDACTED}", result)

    return result


def _is_valid_endpoint(endpoint: str) -> bool:
    if any(ch.isspace() for ch in endpoint):
        return False
    match = _ENDPOINT_URL_RE.match(endpoint)
    if match is None:
        return False
    port_str = match.group(1)
    if port_str is not None:
        port = int(port_str)
        if not (1 <= port <= 65535):
            return False
    return True


def _read_env_value(
    environ: Mapping[str, str],
    name: str,
) -> tuple[str | None, str | None]:
    """Read and trim an env var without ever including its raw value in errors."""
    if name not in environ:
        return None, None
    raw = environ[name]
    if not isinstance(raw, str):
        return None, redact_secrets(f"{name} must be a string value.")
    cleaned = raw.strip()
    if not cleaned:
        return None, None
    return cleaned, None


def load_byok_config(
    environ: Mapping[str, str] | None = None,
) -> BYOKConfigResult:
    """Load and validate BYOK settings strictly from environment variables.

    Reads ``AI_API_KEY``, ``AI_ENDPOINT``, and ``AI_MODEL`` from ``environ``
    (defaulting to ``os.environ``) without hardcoded defaults or secret leakage.
    """
    source = os.environ if environ is None else environ
    if not isinstance(source, Mapping):
        err = redact_secrets("Environment source must be a mapping of variable names to strings.")
        return {
            "ok": False,
            "status": "invalid",
            "config": {"api_key": None, "endpoint": None, "model": None},
            "missing": list(REQUIRED_BYOK_ENV_VARS),
            "errors": [err],
            "error": err,
        }

    missing: list[str] = []
    errors: list[str] = []
    has_validation_error = False

    api_key, key_type_err = _read_env_value(source, ENV_AI_API_KEY)
    if key_type_err is not None:
        has_validation_error = True
        errors.append(redact_secrets(key_type_err))
    elif api_key is None:
        missing.append(ENV_AI_API_KEY)
        errors.append(redact_secrets(f"{ENV_AI_API_KEY} is missing or empty."))
    elif any(ch.isspace() for ch in api_key):
        has_validation_error = True
        api_key = None
        errors.append(
            redact_secrets(f"{ENV_AI_API_KEY} must not contain whitespace or newline characters.")
        )

    endpoint, endpoint_type_err = _read_env_value(source, ENV_AI_ENDPOINT)
    if endpoint_type_err is not None:
        has_validation_error = True
        errors.append(redact_secrets(endpoint_type_err))
    elif endpoint is None:
        missing.append(ENV_AI_ENDPOINT)
        errors.append(redact_secrets(f"{ENV_AI_ENDPOINT} is missing or empty."))
    elif not _is_valid_endpoint(endpoint):
        has_validation_error = True
        endpoint = None
        errors.append(
            redact_secrets(
                f"{ENV_AI_ENDPOINT} must be a valid http:// or https:// URL without embedded credentials or whitespace."
            )
        )

    model, model_type_err = _read_env_value(source, ENV_AI_MODEL)
    if model_type_err is not None:
        has_validation_error = True
        errors.append(redact_secrets(model_type_err))
    elif model is None:
        missing.append(ENV_AI_MODEL)
        errors.append(redact_secrets(f"{ENV_AI_MODEL} is missing or empty."))
    elif any(ch.isspace() for ch in model):
        has_validation_error = True
        model = None
        errors.append(
            redact_secrets(f"{ENV_AI_MODEL} must not contain whitespace or newline characters.")
        )

    redacted_errors = [redact_secrets(msg) for msg in errors]

    if not redacted_errors:
        return {
            "ok": True,
            "status": "configured",
            "config": {
                "api_key": api_key,
                "endpoint": endpoint,
                "model": model,
            },
            "missing": [],
            "errors": [],
            "error": None,
        }

    status: Literal["missing", "invalid"] = "invalid" if has_validation_error else "missing"
    combined_error = redact_secrets(" ".join(redacted_errors))
    return {
        "ok": False,
        "status": status,
        "config": {
            "api_key": api_key,
            "endpoint": endpoint,
            "model": model,
        },
        "missing": missing,
        "errors": redacted_errors,
        "error": combined_error,
    }


def format_byok_status(result: BYOKConfigResult) -> str:
    """Format a BYOK configuration status summary with all sensitive data redacted."""
    config = result["config"]
    api_key_display = REDACTED if config["api_key"] else "<missing>"
    endpoint_display = config["endpoint"] if config["endpoint"] else "<missing>"
    model_display = config["model"] if config["model"] else "<missing>"

    lines = [
        f"BYOK status: {result['status']}",
        f"{ENV_AI_API_KEY}={api_key_display}",
        f"{ENV_AI_ENDPOINT}={endpoint_display}",
        f"{ENV_AI_MODEL}={model_display}",
    ]
    if result["error"]:
        lines.append(f"Error: {result['error']}")

    return redact_secrets("\n".join(lines))
