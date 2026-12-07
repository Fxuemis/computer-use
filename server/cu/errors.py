"""Structured MCP exception types and helper error code sets."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

class BackgroundUnavailableError(RuntimeError):
    """Raised under the No-Foreground Contract when background delivery is unsafe/unsupported."""

    def __init__(
        self,
        action: str,
        window_id: int,
        process_name: str,
        framework: str,
        child_class: str,
        reason: str,
    ) -> None:
        super().__init__(reason)
        self.code = "background_unavailable"
        self.action = action
        self.window_id = int(window_id)
        self.process_name = process_name
        self.framework = framework
        self.child_class = child_class
        self.reason = reason
        self.can_retry_foreground = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": False,
            "code": self.code,
            "action": self.action,
            "window_id": self.window_id,
            "process_name": self.process_name,
            "framework": self.framework,
            "child_class": self.child_class,
            "reason": self.reason,
            "can_retry_foreground": self.can_retry_foreground,
            "hint": "Retry with delivery_mode='foreground' or 'auto' if focusing this window is acceptable.",
        }


class SafetyPolicyError(RuntimeError):
    """Raised when an operation violates a hard security guardrail or policy.json rule."""

    def __init__(self, reason: str, code: str = "blocked_by_policy", window_id: int = 0, process_name: str = "") -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason
        self.window_id = int(window_id)
        self.process_name = process_name

    def to_dict(self) -> Dict[str, Any]:
        res: Dict[str, Any] = {
            "ok": False,
            "code": self.code,
            "error": self.reason,
        }
        if self.window_id:
            res["window_id"] = self.window_id
        if self.process_name:
            res["process_name"] = self.process_name
        return res


class ConfirmationRequiredError(RuntimeError):
    """Raised when a high-risk UI action requires explicit user confirmation (confirmed=true + confirmation_token)."""

    def __init__(
        self,
        action: str,
        target_label: str,
        matched_keyword: str,
        window_id: int = 0,
        process_name: str = "",
        confirmation_token: str = "",
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        msg = (
            f"High-risk action '{action}' on '{target_label}' (matched '{matched_keyword}') "
            "requires confirmed=true and a valid confirmation_token."
        )
        super().__init__(msg)
        self.code = "confirmation_required"
        self.action = action
        self.target_label = target_label
        self.matched_keyword = matched_keyword
        self.window_id = int(window_id)
        self.process_name = process_name
        self.confirmation_token = str(confirmation_token or "")
        self.details = details or {}

    def to_dict(self) -> Dict[str, Any]:
        from . import security
        wrapped_label = security._wrap_untrusted_ui_text(self.target_label)
        safe_error = (
            f"High-risk action '{self.action}' on {wrapped_label} (matched '{self.matched_keyword}') "
            "requires confirmed=true and a valid confirmation_token."
        )
        res: Dict[str, Any] = {
            "ok": False,
            "code": self.code,
            "error": safe_error,
            "action": self.action,
            "target_label": wrapped_label,
            "matched_keyword": self.matched_keyword,
            "window_id": self.window_id,
            "process_name": self.process_name,
            "confirmation_token": self.confirmation_token,
            "expires_in_seconds": int(security.CONFIRM_NONCE_TTL_SECONDS),
            "hint": (
                f"Ask the user for confirmation, then re-invoke with confirmed=true and "
                f"confirmation_token='{self.confirmation_token}' within {int(security.CONFIRM_NONCE_TTL_SECONDS)}s if approved."
            ),
        }
        if self.details:
            res["details"] = security._sanitize_untrusted_dict(self.details)
        return res


class TargetElevatedError(RuntimeError):
    """Raised when UIPI blocks PostMessageW because the target window runs elevated (administrator)."""

    def __init__(self, action: str, window_id: int, process_name: str, child_class: str, reason: str) -> None:
        super().__init__(reason)
        self.code = "target_elevated"
        self.action = action
        self.window_id = int(window_id)
        self.process_name = process_name
        self.child_class = child_class
        self.reason = reason
        self.can_retry_foreground = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": False,
            "code": self.code,
            "action": self.action,
            "window_id": self.window_id,
            "process_name": self.process_name,
            "child_class": self.child_class,
            "reason": self.reason,
            "can_retry_foreground": self.can_retry_foreground,
            "hint": "Target window has higher UIPI integrity (elevated/administrator); non-elevated automation cannot deliver input to it.",
        }


UIA_CONFIRMED_UNEXECUTED_CODES = frozenset({
    "no_uia_element",
    "element_disabled",
    "no_uia_click_pattern",
    "no_uia_value_pattern",
    "value_read_only",
    "value_too_long",
    "no_uia_scroll_pattern",
    "unsupported_action",
    "uia_circuit_open",
})


BATCH_HARD_STOP_CODES = frozenset({
    "blocked_by_policy",
    "blocked_key",
    "password_field_blocked",
    "confirmation_required",
    "target_elevated",
    "policy_error",
    "action_may_have_executed",
    "uia_action_exception",
    "helper_timeout",
    "async_action_uncertain",
    "cancelled",
})


class ActionExecutionError(RuntimeError):
    """Raised when a mutating helper call fails/times out and may already have triggered."""

    def __init__(self, payload: Dict[str, Any]) -> None:
        super().__init__(str(payload.get("error") or "Helper action execution failed."))
        self.payload = dict(payload)

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.payload)


class BatchPartialFailureError(RuntimeError):
    """Raised when batch_actions fails mid-batch, preserving completed results."""

    _TOP_LEVEL_PASSTHROUGH_KEYS = (
        "confirmation_token",
        "target_label",
        "matched_keyword",
        "expires_in_seconds",
        "hint",
        "can_retry_foreground",
        "framework",
        "child_class",
        "action_may_have_executed",
    )

    def __init__(
        self,
        completed: int,
        failed_at: int,
        error: str,
        results: List[Dict[str, Any]],
        code: str = "batch_step_failed",
        extra: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(error)
        self.code = code
        self.completed = completed
        self.failed_at = failed_at
        self.error = error
        self.results = results
        self.extra = dict(extra or {})

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "ok": False,
            "code": self.code,
            "completed": self.completed,
            "failed_at": self.failed_at,
            "error": self.error,
            "results": self.results,
        }
        for key in self._TOP_LEVEL_PASSTHROUGH_KEYS:
            if key in self.extra and key not in out:
                out[key] = self.extra[key]
        return out


class RequestCancelledError(RuntimeError):
    """Raised when the MCP client sends notifications/cancelled for the active request."""

    def __init__(self, req_id: Any = None) -> None:
        super().__init__("Operation cancelled by client.")
        self.code = "cancelled"
        self.req_id = req_id

    def to_dict(self) -> Dict[str, Any]:
        return {"ok": False, "code": self.code, "error": str(self)}
