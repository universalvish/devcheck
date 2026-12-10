"""Part 3 (BYOK AI + Chat + Permission Flow) of DevCheck using Python stdlib."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Literal, TypedDict

from devcheck.security import (
    ENV_AI_API_KEY,
    ENV_AI_ENDPOINT,
    ENV_AI_MODEL,
    REDACTED,
    BYOKConfig,
    BYOKConfigResult,
    load_byok_config,
    redact_secrets,
)

DEFAULT_AI_TIMEOUT: float = 15.0
MAX_HISTORY_MESSAGES: int = 10
USER_AGENT: str = "DevCheck-BYOK/1.0"

TASK_ONLY_SYSTEM_PROMPT: str = (
    "You are DevCheck's focused network diagnostics assistant. "
    "Stay strictly on-task using only the diagnostic context provided by the user. "
    "Explain the most likely root cause(s) clearly and suggest 1-2 safe, practical "
    "next diagnostic steps or fixes. "
    "Do not wander off-task, do not invent facts unsupported by the provided context, "
    "and never claim that you executed commands, modified files, or ran checks autonomously."
)


class ChatMessage(TypedDict):
    role: Literal["system", "user", "assistant"]
    content: str


class AICallResult(TypedDict):
    ok: bool
    content: str | None
    status: int | None
    error: str | None


class ExplainResult(TypedDict):
    ok: bool
    approved: bool
    content: str | None
    error: str | None


class ChatResult(TypedDict):
    ok: bool
    turns: int
    messages: list[ChatMessage]
    error: str | None


ConfigInput = BYOKConfigResult | BYOKConfig | Mapping[str, str] | None


def _sanitize_text(text: str, api_key: str | None = None) -> str:
    """Redact known secret patterns and scrub the active BYOK key if present."""
    safe = text if isinstance(text, str) else str(text)
    if api_key and api_key in safe:
        safe = safe.replace(api_key, REDACTED)
    return redact_secrets(safe)


def _validate_timeout(timeout: float) -> float:
    if (
        not isinstance(timeout, (int, float))
        or isinstance(timeout, bool)
        or timeout != timeout  # NaN check
        or timeout == float("inf")
        or timeout <= 0
    ):
        raise ValueError("Timeout must be a finite number greater than 0.")
    return float(timeout)


def _validate_max_history(max_history: int) -> int:
    if isinstance(max_history, bool) or not isinstance(max_history, int) or max_history < 1:
        raise ValueError("max_history must be an integer greater than or equal to 1.")
    return max_history


def _resolve_byok_config(config: ConfigInput) -> BYOKConfigResult:
    """Validate BYOK config through load_byok_config regardless of input shape."""
    if config is None:
        return load_byok_config()

    if not isinstance(config, Mapping):
        return load_byok_config(config)  # type: ignore[arg-type]

    # Case 1: BYOKConfigResult produced by load_byok_config(...)
    if "config" in config and isinstance(config.get("config"), Mapping):
        inner = config["config"]
        env_map: dict[str, str] = {}
        if inner.get("api_key") is not None:
            env_map[ENV_AI_API_KEY] = inner["api_key"]
        if inner.get("endpoint") is not None:
            env_map[ENV_AI_ENDPOINT] = inner["endpoint"]
        if inner.get("model") is not None:
            env_map[ENV_AI_MODEL] = inner["model"]
        validated = load_byok_config(env_map)
        if not validated["ok"]:
            return validated
        if config.get("ok") is False:
            err = redact_secrets(str(config.get("error") or "BYOK configuration is not ready."))
            return {
                "ok": False,
                "status": "invalid",
                "config": {"api_key": None, "endpoint": None, "model": None},
                "missing": list(config.get("missing", [])),
                "errors": [err],
                "error": err,
            }
        return validated

    # Case 2: BYOKConfig dict ({"api_key": ..., "endpoint": ..., "model": ...})
    if any(key in config for key in ("api_key", "endpoint", "model")):
        env_map = {}
        if config.get("api_key") is not None:
            env_map[ENV_AI_API_KEY] = config["api_key"]  # type: ignore[assignment]
        if config.get("endpoint") is not None:
            env_map[ENV_AI_ENDPOINT] = config["endpoint"]  # type: ignore[assignment]
        if config.get("model") is not None:
            env_map[ENV_AI_MODEL] = config["model"]  # type: ignore[assignment]
        return load_byok_config(env_map)

    # Case 3: Environment mapping ({"AI_API_KEY": ..., "AI_ENDPOINT": ..., "AI_MODEL": ...})
    return load_byok_config(config)


def _prepare_outbound_messages(
    messages: Sequence[Mapping[str, Any]],
    max_history: int,
    api_key: str | None = None,
) -> list[ChatMessage]:
    """Build bounded, redacted outbound messages with TASK_ONLY_SYSTEM_PROMPT pinned first."""
    cleaned: list[ChatMessage] = []
    for item in messages:
        if not isinstance(item, Mapping):
            continue
        role = item.get("role")
        content = item.get("content")
        if role not in ("user", "assistant"):
            continue
        if not isinstance(content, str):
            continue
        safe_content = _sanitize_text(content, api_key=api_key).strip()
        if not safe_content:
            continue
        cleaned.append({"role": role, "content": safe_content})

    bounded = cleaned[-max_history:]
    return [{"role": "system", "content": TASK_ONLY_SYSTEM_PROMPT}, *bounded]


def _extract_response_text(payload: Any) -> str | None:
    """Extract assistant reply text from standard BYOK chat/completion JSON shapes."""
    if not isinstance(payload, dict):
        return None

    choices = payload.get("choices")
    if isinstance(choices, list) and choices:
        first = choices[0]
        if isinstance(first, dict):
            message = first.get("message")
            if isinstance(message, dict):
                content = message.get("content")
                if isinstance(content, str) and content.strip():
                    return content.strip()
                if isinstance(content, list):
                    parts = [
                        block.get("text", "")
                        for block in content
                        if isinstance(block, dict) and isinstance(block.get("text"), str)
                    ]
                    joined = "".join(parts).strip()
                    if joined:
                        return joined
            text_val = first.get("text")
            if isinstance(text_val, str) and text_val.strip():
                return text_val.strip()

    for key in ("output_text", "content"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()

    message = payload.get("message")
    if isinstance(message, dict):
        content = message.get("content")
        if isinstance(content, str) and content.strip():
            return content.strip()

    return None


def ask_permission(
    action_text: str,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], object] = print,
) -> bool:
    """Require explicit y/yes approval before executing an AI call or action."""
    safe_action = redact_secrets(action_text).strip() or "perform requested action"
    output_fn(f"[Permission] {safe_action}")

    try:
        raw_reply = input_fn("Approve? [y/N]: ")
    except (EOFError, KeyboardInterrupt):
        return False

    if not isinstance(raw_reply, str):
        return False

    normalized = raw_reply.strip().lower()
    return normalized in ("y", "yes")


def call_byok_ai(
    messages: Sequence[Mapping[str, Any]],
    config: ConfigInput = None,
    timeout: float = DEFAULT_AI_TIMEOUT,
    *,
    max_history: int = MAX_HISTORY_MESSAGES,
) -> AICallResult:
    """Call the configured BYOK AI endpoint with redacted, bounded messages."""
    try:
        validated_timeout = _validate_timeout(timeout)
        validated_max_history = _validate_max_history(max_history)
    except ValueError as exc:
        return {
            "ok": False,
            "content": None,
            "status": None,
            "error": redact_secrets(str(exc)),
        }

    config_result = _resolve_byok_config(config)
    if not config_result["ok"]:
        return {
            "ok": False,
            "content": None,
            "status": None,
            "error": redact_secrets(
                config_result["error"] or "BYOK configuration is missing or invalid."
            ),
        }

    api_key = config_result["config"]["api_key"]
    endpoint = config_result["config"]["endpoint"]
    model = config_result["config"]["model"]
    if not api_key or not endpoint or not model:
        return {
            "ok": False,
            "content": None,
            "status": None,
            "error": redact_secrets("BYOK configuration is incomplete."),
        }

    if not isinstance(messages, Sequence) or isinstance(messages, (str, bytes)):
        return {
            "ok": False,
            "content": None,
            "status": None,
            "error": redact_secrets("Messages must be a sequence of message mappings."),
        }

    outbound_messages = _prepare_outbound_messages(
        messages, max_history=validated_max_history, api_key=api_key
    )
    if len(outbound_messages) <= 1:
        return {
            "ok": False,
            "content": None,
            "status": None,
            "error": redact_secrets("At least one non-empty user or assistant message is required."),
        }

    payload = {
        "model": model,
        "messages": outbound_messages,
    }
    body_bytes = json.dumps(payload).encode("utf-8")

    request = urllib.request.Request(
        endpoint,
        data=body_bytes,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": f"Bearer {api_key}",
            "User-Agent": USER_AGENT,
        },
    )

    try:
        with urllib.request.urlopen(request, timeout=validated_timeout) as response:
            raw_status = getattr(response, "status", None)
            if raw_status is None:
                raw_status = response.getcode()
            status = int(raw_status) if raw_status is not None else None
            raw_body = response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        detail = ""
        try:
            detail = exc.read().decode("utf-8", errors="replace").strip()[:400]
        except Exception:  # noqa: BLE001
            detail = ""
        finally:
            exc.close()
        reason = str(exc.reason).strip() if exc.reason else ""
        base_msg = f"BYOK API HTTP {status} {reason}".strip()
        full_msg = f"{base_msg}: {detail}" if detail else base_msg
        return {
            "ok": False,
            "content": None,
            "status": status,
            "error": _sanitize_text(full_msg, api_key=api_key),
        }
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, TimeoutError):
            msg = f"BYOK API request timed out after {validated_timeout:.2f}s."
        else:
            msg = f"BYOK API request failed: {exc.reason}"
        return {
            "ok": False,
            "content": None,
            "status": None,
            "error": _sanitize_text(msg, api_key=api_key),
        }
    except TimeoutError:
        return {
            "ok": False,
            "content": None,
            "status": None,
            "error": _sanitize_text(
                f"BYOK API request timed out after {validated_timeout:.2f}s.",
                api_key=api_key,
            ),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "content": None,
            "status": None,
            "error": _sanitize_text(
                f"BYOK API request failed: {exc}",
                api_key=api_key,
            ),
        }

    try:
        parsed = json.loads(raw_body)
    except json.JSONDecodeError as exc:
        return {
            "ok": False,
            "content": None,
            "status": status,
            "error": _sanitize_text(
                f"BYOK API returned invalid JSON: {exc.msg}",
                api_key=api_key,
            ),
        }

    extracted = _extract_response_text(parsed)
    if extracted is None:
        return {
            "ok": False,
            "content": None,
            "status": status,
            "error": _sanitize_text(
                "BYOK API returned an unexpected JSON response shape.",
                api_key=api_key,
            ),
        }

    safe_content = _sanitize_text(extracted, api_key=api_key)
    return {
        "ok": True,
        "content": safe_content,
        "status": status,
        "error": None,
    }


def run_explain(
    context_text: str,
    config: ConfigInput = None,
    *,
    timeout: float = DEFAULT_AI_TIMEOUT,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], object] = print,
) -> ExplainResult:
    """Explain diagnostic context via BYOK AI using Permission -> Action -> Result."""
    safe_context = redact_secrets(context_text).strip()
    if not safe_context:
        err = redact_secrets("Diagnostic context must not be empty.")
        output_fn(f"[Result] Error: {err}")
        return {
            "ok": False,
            "approved": False,
            "content": None,
            "error": err,
        }

    approved = ask_permission(
        "Send redacted diagnostic context to BYOK AI for explanation.",
        input_fn=input_fn,
        output_fn=output_fn,
    )
    if not approved:
        output_fn("[Result] Explanation cancelled: permission not granted.")
        return {
            "ok": False,
            "approved": False,
            "content": None,
            "error": "Permission denied by user.",
        }

    output_fn("[Action] Requesting BYOK AI explanation for redacted diagnostic context...")
    messages: list[ChatMessage] = [
        {
            "role": "user",
            "content": (
                "Explain the likely root cause and 1-2 safe, practical next diagnostic "
                f"steps for this DevCheck output:\n\n{safe_context}"
            ),
        }
    ]
    ai_result = call_byok_ai(messages, config=config, timeout=timeout)

    if ai_result["ok"] and ai_result["content"] is not None:
        safe_content = redact_secrets(ai_result["content"])
        output_fn(f"[Result] {safe_content}")
        return {
            "ok": True,
            "approved": True,
            "content": safe_content,
            "error": None,
        }

    safe_error = redact_secrets(ai_result["error"] or "BYOK AI explanation failed.")
    output_fn(f"[Result] Error: {safe_error}")
    return {
        "ok": False,
        "approved": True,
        "content": None,
        "error": safe_error,
    }


def run_chat(
    initial_context: str,
    config: ConfigInput = None,
    *,
    timeout: float = DEFAULT_AI_TIMEOUT,
    max_history: int = MAX_HISTORY_MESSAGES,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], object] = print,
) -> ChatResult:
    """Run an interactive BYOK diagnostic chat with Permission -> Action -> Result."""
    try:
        validated_max_history = _validate_max_history(max_history)
    except ValueError as exc:
        err = redact_secrets(str(exc))
        output_fn(f"[Result] Error: {err}")
        return {
            "ok": False,
            "turns": 0,
            "messages": [],
            "error": err,
        }

    safe_initial = redact_secrets(initial_context).strip()
    history: list[ChatMessage] = []
    if safe_initial:
        history.append(
            {
                "role": "user",
                "content": f"Diagnostic context:\n{safe_initial}",
            }
        )

    turns = 0
    last_error: str | None = None
    output_fn("DevCheck BYOK Chat (type 'exit' or 'quit' to leave).")

    while True:
        try:
            raw_input = input_fn("You> ")
        except (EOFError, KeyboardInterrupt):
            output_fn("[Result] Chat session ended.")
            break

        user_text = raw_input.strip() if isinstance(raw_input, str) else ""
        if not user_text:
            continue

        if user_text.lower() in ("exit", "quit"):
            output_fn("[Result] Chat session ended.")
            break

        safe_user_text = redact_secrets(user_text)
        approved = ask_permission(
            f"Send redacted chat message to BYOK AI: {safe_user_text}",
            input_fn=input_fn,
            output_fn=output_fn,
        )
        if not approved:
            output_fn("[Result] AI call cancelled: permission not granted.")
            continue

        output_fn("[Action] Sending redacted message to BYOK AI...")
        user_msg: ChatMessage = {"role": "user", "content": safe_user_text}
        candidate_messages = [*history, user_msg][-validated_max_history:]

        ai_result = call_byok_ai(
            candidate_messages,
            config=config,
            timeout=timeout,
            max_history=validated_max_history,
        )

        if ai_result["ok"] and ai_result["content"] is not None:
            safe_reply = redact_secrets(ai_result["content"])
            output_fn(f"[Result] {safe_reply}")
            history.append(user_msg)
            history.append({"role": "assistant", "content": safe_reply})
            history = history[-validated_max_history:]
            turns += 1
            last_error = None
        else:
            safe_error = redact_secrets(ai_result["error"] or "BYOK AI request failed.")
            output_fn(f"[Result] Error: {safe_error}")
            last_error = safe_error

    return {
        "ok": last_error is None,
        "turns": turns,
        "messages": list(history),
        "error": last_error,
    }
