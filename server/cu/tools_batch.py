"""Condition polling (wait_for) and transactional batch_actions MCP tool implementations."""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from .errors import BATCH_HARD_STOP_CODES, BatchPartialFailureError, RequestCancelledError
from . import state
from . import security
from . import windows as _win_mod
from . import capture
from . import tools_discovery
from . import tools_pointer
from . import tools_text

def _wait_for_text_condition(
    window_id: int, info: Dict[str, Any], args: Dict[str, Any]
) -> Dict[str, Any]:
    query = str(args.get("text", "")).strip()
    if not query:
        raise ValueError("'text' is required when waiting for text.")
    timeout = max(0.2, min(float(args.get("timeout_seconds", args.get("timeout", 8.0))), 20.0))
    exact = bool(args.get("exact", False))
    region = args.get("region")
    click_when_found = bool(args.get("click", False))
    strict = bool(args.get("strict", False))
    confirmed = bool(args.get("confirmed", False))
    ocr_lang = args.get("ocr_lang")
    mode = capture._normalize_delivery_mode(args.get("delivery_mode"))
    capture_backend = capture._normalize_capture_backend(args.get("capture_backend"))
    allow_fg_cap = mode != "background"
    deadline = time.time() + timeout
    proc_name = str(info.get("process_name") or "")

    obs = state._ensure_obs(window_id)
    state._invalidate_observation(window_id)
    state._check_cancelled()
    match = capture._find_text_in_window(
        window_id,
        query,
        exact=exact,
        region=region,
        allow_foreground_fallback=allow_fg_cap,
        capture_backend=capture_backend,
        ocr_lang=ocr_lang,
        process_name=proc_name,
    )
    last_fp = obs.last_fingerprint
    sleep_s = 0.08
    while match is None and time.time() < deadline:
        state._sleep_cancellable(sleep_s)
        sleep_s = min(0.15, sleep_s + 0.02)
        raw_im, bounds, _ = capture._capture_window_image(
            window_id, allow_foreground_fallback=allow_fg_cap, capture_backend=capture_backend
        )
        fp = capture._image_fingerprint(raw_im)
        if fp == last_fp:
            continue
        last_fp = fp
        state._invalidate_observation(window_id)
        match = capture._find_text_in_window(
            window_id,
            query,
            exact=exact,
            region=region,
            pre_captured=(raw_im, bounds, fp),
            allow_foreground_fallback=allow_fg_cap,
            capture_backend=capture_backend,
            ocr_lang=ocr_lang,
            process_name=proc_name,
        )
        last_fp = obs.last_fingerprint or fp

    if match is None:
        raise TimeoutError(f"Timed out after {timeout:.1f}s waiting for text '{query}' in window {window_id}.")

    out: Dict[str, Any] = {"matched": True, "condition": "text", "match": match}
    if click_when_found:
        offset_x = int(args.get("offset_x", 0))
        offset_y = int(args.get("offset_y", 0))
        sx = int(match["screen_x"]) + offset_x
        sy = int(match["screen_y"]) + offset_y
        runtime_id: Optional[List[int]] = None
        tok: Optional[str] = None
        aid = ""
        ct = ""
        inspected = False
        if match.get("source") == "uia" and offset_x == 0 and offset_y == 0:
            el_idx = match.get("element_index")
            if el_idx is not None and el_idx in obs.elements:
                el_info = obs.elements[el_idx]
                runtime_id = el_info.get("runtime_id")
                tok = el_info.get("token")
                aid = str(el_info.get("automation_id") or "")
                ct = str(el_info.get("control_type") or "")
                inspected = True
        out["click"] = tools_pointer._dispatch_click_point(
            window_id,
            info,
            sx,
            sy,
            delivery_mode=mode,
            runtime_id=runtime_id,
            token=tok,
            strict=strict,
            confirmed=confirmed,
            known_label=str(match.get("matched_text") or query),
            confirmation_token=args.get("confirmation_token"),
            automation_id=aid,
            control_type=ct,
            target_inspected=inspected,
        )
        state._invalidate_observation(window_id)
    return out


def _wait_for_title_change(window_id: int, args: Dict[str, Any]) -> Dict[str, Any]:
    timeout = max(0.2, min(float(args.get("timeout_seconds", args.get("timeout", 8.0))), 20.0))
    prev = args.get("previous_title")
    if prev is None:
        prev = _win_mod._get_window_title(window_id)
    prev_str = str(prev)
    title_contains = str(args.get("title_contains", "")).strip().lower()
    deadline = time.time() + timeout

    while time.time() < deadline:
        state._check_cancelled()
        cur = _win_mod._get_window_title(window_id)
        changed = cur != prev_str
        contains_ok = (not title_contains) or (title_contains in cur.lower())
        if changed and contains_ok:
            return {"matched": True, "condition": "title_change", "previous_title": prev_str, "title": cur}
        if title_contains and contains_ok and not args.get("require_change", False):
            return {"matched": True, "condition": "title_change", "previous_title": prev_str, "title": cur}
        state._sleep_cancellable(0.06)

    raise TimeoutError(f"Timed out after {timeout:.1f}s waiting for title change on window {window_id}.")


def _wait_for_visual_change(window_id: int, args: Dict[str, Any]) -> Dict[str, Any]:
    timeout = max(0.2, min(float(args.get("timeout_seconds", args.get("timeout", 8.0))), 20.0))
    settle_ms = max(0, min(int(args.get("settle_ms", 0)), 2000))
    mode = capture._normalize_delivery_mode(args.get("delivery_mode"))
    capture_backend = capture._normalize_capture_backend(args.get("capture_backend"))
    allow_fg_cap = mode != "background"
    obs = state._get_obs(window_id)
    baseline = args.get("baseline_fingerprint")
    if not baseline:
        if obs and obs.screenshot and obs.screenshot.fingerprint:
            baseline = obs.screenshot.fingerprint
        else:
            raw_im, _, _ = capture._capture_window_image(
                window_id, allow_foreground_fallback=allow_fg_cap, capture_backend=capture_backend
            )
            baseline = capture._image_fingerprint(raw_im)

    t0 = time.perf_counter()
    deadline = time.time() + timeout
    while time.time() < deadline:
        state._check_cancelled()
        raw_im, _, _ = capture._capture_window_image(
            window_id, allow_foreground_fallback=allow_fg_cap, capture_backend=capture_backend
        )
        fp = capture._image_fingerprint(raw_im)
        if fp != baseline:
            if settle_ms > 0:
                state._sleep_cancellable(settle_ms / 1000.0)
                raw_im, _, _ = capture._capture_window_image(
                    window_id, allow_foreground_fallback=allow_fg_cap, capture_backend=capture_backend
                )
                fp = capture._image_fingerprint(raw_im)
            state._invalidate_observation(window_id)
            return {
                "matched": True,
                "condition": "visual_change",
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                "baseline_fingerprint": baseline,
                "fingerprint": fp,
            }
        state._sleep_cancellable(0.06)

    raise TimeoutError(f"Timed out after {timeout:.1f}s waiting for visual change on window {window_id}.")


def _wait_for_new_window(
    args: Dict[str, Any],
    exclude_ids: Optional[set[int]] = None,
    current_hwnd: Optional[int] = None,
) -> Dict[str, Any]:
    timeout = max(0.2, min(float(args.get("timeout_seconds", args.get("timeout", 6.0))), 20.0))
    proc_filter = str(args.get("process_name", "")).strip().lower()
    title_filter = str(args.get("title_contains", "")).strip().lower()
    excluded = set(exclude_ids or set())
    for eid in args.get("exclude_window_ids", []) or []:
        excluded.add(int(eid))
    if current_hwnd is not None:
        excluded.add(int(current_hwnd))

    deadline = time.time() + timeout
    while time.time() < deadline:
        state._check_cancelled()
        for w in _win_mod._enumerate_windows():
            if w["blocked_for_input"]:
                continue
            if w["id"] in excluded:
                continue
            if proc_filter and proc_filter not in (w.get("process_name") or "").lower():
                continue
            if title_filter and title_filter not in (w.get("title") or "").lower():
                continue
            _win_mod._require_target_window(w["id"])
            return w
        state._sleep_cancellable(0.06)

    raise TimeoutError(f"Timed out after {timeout:.1f}s waiting for a matching new window.")


def tool_wait_for(args: Dict[str, Any]) -> Any:
    condition = str(args.get("condition", "text")).strip().lower()
    if condition == "new_window":
        win = _wait_for_new_window(args)
        return {"matched": True, "condition": "new_window", "window": security._copy_window_with_wrapped_title(win)}

    if "window_id" not in args:
        raise ValueError(f"'window_id' is required for condition '{condition}'.")
    window_id = int(args["window_id"])

    if condition == "text":
        if bool(args.get("click", False)):
            with state._mutation_guard():
                info = _win_mod._require_target_window(window_id)
                res = _wait_for_text_condition(window_id, info, args)
                return tools_discovery._maybe_return_state(window_id, args, security._wrap_action_result_untrusted(res))
        info = _win_mod._require_target_window(window_id)
        res = _wait_for_text_condition(window_id, info, args)
        return tools_discovery._maybe_return_state(window_id, args, security._wrap_action_result_untrusted(res))
    info = _win_mod._require_target_window(window_id)
    if condition == "title_change":
        res = _wait_for_title_change(window_id, args)
        return tools_discovery._maybe_return_state(window_id, args, security._wrap_action_result_untrusted(res))
    if condition == "visual_change":
        res = _wait_for_visual_change(window_id, args)
        return tools_discovery._maybe_return_state(window_id, args, security._wrap_action_result_untrusted(res))
    raise ValueError(f"Unsupported wait_for condition '{condition}'. Use text, title_change, visual_change, or new_window.")


def tool_batch_actions(args: Dict[str, Any]) -> Any:
    with state._mutation_guard():
        return _exec_batch_actions(args)


def _exec_batch_actions(args: Dict[str, Any]) -> Any:
    window_id = int(args["window_id"])
    cur_hwnd = window_id
    cur_info = _win_mod._require_target_window(cur_hwnd)
    top_mode = capture._normalize_delivery_mode(args.get("delivery_mode"))
    top_cap_backend = capture._normalize_capture_backend(args.get("capture_backend"))
    stop_on_error = bool(args.get("stop_on_error", True))
    actions = args.get("actions")
    if not isinstance(actions, list) or not actions:
        raise ValueError("'actions' must be a non-empty list of action objects.")
    if len(actions) > 20:
        raise ValueError("Maximum 20 actions allowed per batch_actions call.")

    batch_initial_ids = {w["id"] for w in _win_mod._enumerate_windows()}
    results: List[Dict[str, Any]] = []
    succeeded = 0
    failed = 0

    for idx, step in enumerate(actions):
        act_type = str(step.get("type", "")).strip().lower() if isinstance(step, dict) else ""
        try:
            state._check_cancelled()
            if not isinstance(step, dict):
                raise ValueError(f"Action at index {idx} must be an object.")
            if act_type != "switch_to_new_window":
                cur_info = _win_mod._require_target_window(cur_hwnd)
            step_args = dict(step)
            if "delivery_mode" not in step_args:
                step_args["delivery_mode"] = top_mode
            if "capture_backend" not in step_args:
                step_args["capture_backend"] = top_cap_backend

            if act_type == "click":
                step_res: Dict[str, Any] = tools_pointer._exec_click(cur_hwnd, cur_info, step_args)
            elif act_type == "click_text":
                step_res = tools_pointer._exec_click_text(cur_hwnd, cur_info, step_args)
            elif act_type == "press_key":
                step_res = tools_text._exec_press_key(cur_hwnd, cur_info, step_args)
            elif act_type == "type_text":
                step_res = tools_text._exec_type_text(cur_hwnd, cur_info, step_args)
            elif act_type == "scroll":
                step_res = tools_pointer._exec_scroll(cur_hwnd, cur_info, step_args)
            elif act_type == "drag":
                step_res = tools_pointer._exec_drag(cur_hwnd, cur_info, step_args)
            elif act_type == "set_value":
                step_res = tools_text._exec_set_value(cur_hwnd, step_args, info=cur_info)
            elif act_type == "secondary_action":
                step_res = tools_text._exec_secondary_action(cur_hwnd, step_args, info=cur_info)
            elif act_type == "activate":
                capture._activate_hwnd(cur_hwnd)
                cur_info = _win_mod._require_target_window(cur_hwnd)
                step_res = {"activated": cur_hwnd}
            elif act_type == "wait":
                sec = max(0.0, min(float(step_args.get("seconds", 0.2)), 5.0))
                state._sleep_cancellable(sec)
                step_res = {"waited": sec}
            elif act_type == "wait_for_text":
                step_res = _wait_for_text_condition(cur_hwnd, cur_info, step_args)
            elif act_type == "wait_for_title_change":
                step_res = _wait_for_title_change(cur_hwnd, step_args)
            elif act_type == "wait_for_change":
                step_res = _wait_for_visual_change(cur_hwnd, step_args)
            elif act_type == "switch_to_new_window":
                new_win = _wait_for_new_window(step_args, exclude_ids=batch_initial_ids, current_hwnd=cur_hwnd)
                state._invalidate_observation(cur_hwnd)
                cur_hwnd = int(new_win["id"])
                cur_info = new_win
                step_mode = capture._normalize_delivery_mode(step_args.get("delivery_mode"))
                if step_mode == "foreground":
                    capture._activate_hwnd(cur_hwnd)
                step_res = {"switched_to_window": new_win}
            else:
                raise ValueError(f"Unsupported batch action type '{act_type}' at index {idx}.")

            entry: Dict[str, Any] = {"index": idx, "type": act_type, "ok": True}
            if isinstance(step_res, dict):
                wrapped_step = security._wrap_action_result_untrusted(step_res)
                entry.update({k: v for k, v in wrapped_step.items() if k not in {"index", "type", "ok"}})
            is_async_step = bool(
                isinstance(step_res, dict) and (
                    step_res.get("async")
                    or step_res.get("requires_reobserve")
                    or (
                        isinstance(step_res.get("uia"), dict)
                        and (step_res["uia"].get("async") or step_res["uia"].get("requires_reobserve"))
                    )
                )
            )
            if is_async_step:
                entry["async"] = True
                entry["outcome"] = "uncertain_async"
                entry["requires_reobserve"] = True
            results.append(entry)
            succeeded += 1
            if is_async_step and idx < len(actions) - 1:
                state._invalidate_observation(window_id)
                if cur_hwnd != window_id:
                    state._invalidate_observation(cur_hwnd)
                raise BatchPartialFailureError(
                    completed=succeeded,
                    failed_at=idx,
                    error="Batch step returned uncertain async UIA outcome; stopping before remaining steps for re-observation.",
                    results=results,
                    code="async_action_uncertain",
                )
        except RequestCancelledError as exc:
            results.append({
                "index": idx,
                "type": act_type,
                "ok": False,
                "code": "cancelled",
                "error": str(exc),
            })
            state._invalidate_observation(window_id)
            if cur_hwnd != window_id:
                state._invalidate_observation(cur_hwnd)
            raise BatchPartialFailureError(
                completed=succeeded,
                failed_at=idx,
                error=str(exc),
                results=results,
                code="cancelled",
            ) from exc
        except BatchPartialFailureError:
            raise
        except Exception as exc:
            err_dict: Dict[str, Any]
            if hasattr(exc, "to_dict"):
                err_dict = exc.to_dict()  # type: ignore[assignment]
            else:
                err_dict = {"ok": False, "code": "step_error", "error": f"{type(exc).__name__}: {exc}"}
            err_msg = str(err_dict.get("error") or err_dict.get("reason") or exc)
            err_code = str(err_dict.get("code") or "step_error")
            err_entry: Dict[str, Any] = {
                "index": idx,
                "type": act_type,
                "ok": False,
                "code": err_code,
                "error": err_msg,
            }
            for k, v in err_dict.items():
                if k not in {"index", "type", "ok", "code", "error"}:
                    err_entry[k] = v
            results.append(err_entry)
            failed += 1
            if stop_on_error or err_code in BATCH_HARD_STOP_CODES or err_dict.get("action_may_have_executed"):
                state._invalidate_observation(window_id)
                if cur_hwnd != window_id:
                    state._invalidate_observation(cur_hwnd)
                raise BatchPartialFailureError(
                    completed=succeeded,
                    failed_at=idx,
                    error=err_msg,
                    results=results,
                    code=err_code,
                    extra=err_dict,
                )

    state._invalidate_observation(window_id)
    if cur_hwnd != window_id:
        state._invalidate_observation(cur_hwnd)
    return tools_discovery._maybe_return_state(
        cur_hwnd,
        args,
        {
            "ok": failed == 0,
            "initial_window_id": window_id,
            "window_id": cur_hwnd,
            "completed": succeeded,
            "failed": failed,
            "results": results,
        },
        default_wait_ms=80,
    )
