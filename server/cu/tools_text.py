"""Keyboard, text typing, UIA ValuePattern, and secondary action MCP tool implementations."""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from .errors import (
    ActionExecutionError,
    BackgroundUnavailableError,
    SafetyPolicyError,
    UIA_CONFIRMED_UNEXECUTED_CODES,
)
from . import win32_api
from . import state
from . import ipc
from . import overlay
from . import security
from . import windows as _win_mod
from . import capture
from . import input_delivery
from . import tools_discovery
from . import tools_pointer

def _exec_press_key(window_id: int, info: Dict[str, Any], args: Dict[str, Any]) -> Dict[str, Any]:
    key_expr = str(args["key"]).strip()
    if not key_expr:
        raise ValueError("'key' cannot be empty.")

    chords = [c.strip() for c in key_expr.split(",") if c.strip()]
    if not chords:
        raise ValueError("'key' cannot be empty.")
    parsed_chords = [input_delivery._parse_key_chord(c) for c in chords]

    security._check_submit_key_confirmation(
        window_id,
        info,
        parsed_chords,
        confirmed=bool(args.get("confirmed", False)),
        confirmation_token=args.get("confirmation_token"),
        action="press_key",
    )

    mode = capture._normalize_delivery_mode(args.get("delivery_mode"))
    framework = info.get("framework", "unknown")
    fallback_reason = ""
    nav_only = input_delivery._is_focus_navigation_only_chords(parsed_chords)

    if mode != "foreground":
        target_hwnd = input_delivery._find_editable_child_hwnd(window_id) or window_id
        child_cls = _win_mod._get_window_class(target_hwnd)
        if all(input_delivery._can_post_key_chord(target_hwnd, framework, vks) for vks in parsed_chords):
            if not nav_only:
                if security._is_win32_password_edit(target_hwnd):
                    raise SafetyPolicyError(
                        "Refusing to send keys into a Win32 ES_PASSWORD control.",
                        code="password_field_blocked",
                        window_id=window_id,
                        process_name=str(info.get("process_name") or ""),
                    )
                security._assert_focused_not_password(window_id, info)
            for idx, vks in enumerate(parsed_chords):
                if idx > 0:
                    time.sleep(0.03)
                input_delivery._post_background_key_chord(target_hwnd, vks, window_id=window_id, info=info)
            return {
                "pressed": {
                    "window_id": window_id,
                    "target_hwnd": target_hwnd,
                    "key": key_expr,
                    "vks": parsed_chords if len(parsed_chords) > 1 else parsed_chords[0],
                },
                "delivery_used": "background",
                "channel": "win32_postmessage",
            }
        fallback_reason = (
            f"Key sequence '{key_expr}' cannot be safely delivered in background to '{child_cls}' (framework={framework})."
        )
        if mode == "background":
            raise BackgroundUnavailableError(
                action="press_key",
                window_id=window_id,
                process_name=info.get("process_name", ""),
                framework=framework,
                child_class=child_cls,
                reason=fallback_reason,
            )

    security._assert_not_elevated_for_foreground(window_id, info, "press_key")
    capture._activate_hwnd(window_id)
    security._ensure_foreground_belongs_to_target(window_id, info, "press_key")
    if not nav_only:
        security._assert_focused_not_password(window_id, info, global_focus=True)
    for idx, vks in enumerate(parsed_chords):
        if idx > 0:
            time.sleep(0.03)
        input_delivery._send_key_chord(vks)
    res: Dict[str, Any] = {
        "pressed": {"window_id": window_id, "key": key_expr, "vks": parsed_chords if len(parsed_chords) > 1 else parsed_chords[0]},
        "delivery_used": "foreground",
        "channel": "send_input",
    }
    if fallback_reason:
        res["fallback_reason"] = fallback_reason
    return res


def _exec_type_text(window_id: int, info: Dict[str, Any], args: Dict[str, Any]) -> Dict[str, Any]:
    text = str(args["text"])
    clear_first = bool(args.get("clear_first", False))
    press_enter = bool(args.get("press_enter", False))
    if text.endswith("\n"):
        text = text.rstrip("\r\n")
        press_enter = True

    mode = capture._normalize_delivery_mode(args.get("delivery_mode"))
    framework = info.get("framework", "unknown")
    el_idx = args.get("element_index")
    el_tok = args.get("element_token")
    has_xy = args.get("x") is not None and args.get("y") is not None

    runtime_id: Optional[List[int]] = None
    token: Optional[str] = None
    sx: Optional[int] = None
    sy: Optional[int] = None
    el_dict: Optional[Dict[str, Any]] = None

    if el_idx is not None or el_tok is not None:
        el_dict, runtime_id, token = capture._resolve_element_ref(window_id, el_idx, el_tok)
        if el_dict and el_dict.get("is_password"):
            raise SafetyPolicyError(
                "Refusing to type into a password input field.",
                code="password_field_blocked",
                window_id=window_id,
                process_name=str(info.get("process_name") or ""),
            )
        if el_dict and el_dict.get("rect") and len(el_dict["rect"]) == 4:
            r = el_dict["rect"]
            sx = int(round((r[0] + r[2]) / 2.0))
            sy = int(round((r[1] + r[3]) / 2.0))
    elif has_xy:
        sx, sy = capture._resolve_screen_point(window_id, args.get("x"), args.get("y"), None, args.get("screenshot_id"), None)

    candidate_hwnd = 0
    if sx is not None and sy is not None:
        candidate_hwnd = input_delivery._child_window_at_screen_point(window_id, sx, sy)
        if candidate_hwnd and candidate_hwnd != window_id and security._is_win32_password_edit(candidate_hwnd):
            raise SafetyPolicyError(
                "Refusing to type into a Win32 ES_PASSWORD field.",
                code="password_field_blocked",
                window_id=window_id,
                process_name=str(info.get("process_name") or ""),
            )

    type_nonce_verified = False
    if press_enter:
        pol = security._get_security_policy()
        if pol["require_confirmation_for_high_risk"]:
            tgt_lbl = ""
            tgt_aid = ""
            tgt_ct = ""
            if el_dict is not None:
                tgt_lbl = str(el_dict.get("name") or "")
                tgt_aid = str(el_dict.get("automation_id") or "")
                tgt_ct = str(el_dict.get("control_type") or "")
            elif sx is not None and sy is not None:
                tgt_lbl, tgt_aid, tgt_ct = security._inspect_point_label_for_risk(window_id, sx, sy)
            tgt_kw, tgt_disp = (
                security._assess_target_risk(
                    window_id,
                    tgt_lbl,
                    automation_id=tgt_aid,
                    control_type=tgt_ct,
                    keywords=pol["high_risk_keywords"],
                )
                if (tgt_lbl or tgt_aid or tgt_ct)
                else (None, "")
            )
            if tgt_kw:
                tgt_key = (
                    f"tok:{token}"
                    if token
                    else (f"xy:{sx},{sy}" if sx is not None and sy is not None else "vks:[[13]]")
                )
                security._enforce_or_consume_confirmation(
                    confirmed=bool(args.get("confirmed", False)),
                    confirmation_token=args.get("confirmation_token"),
                    window_id=window_id,
                    action="type_text",
                    target_key=tgt_key,
                    target_label=tgt_disp,
                    matched_keyword=tgt_kw,
                    process_name=str(info.get("process_name") or ""),
                )
                type_nonce_verified = True
            else:
                type_nonce_verified = security._check_submit_key_confirmation(
                    window_id,
                    info,
                    [[0x0D]],
                    confirmed=bool(args.get("confirmed", False)),
                    confirmation_token=args.get("confirmation_token"),
                    action="type_text",
                )

    if sx is None and sy is None and el_idx is None and el_tok is None:
        security._assert_focused_not_password(window_id, info)

    fallback_reason = ""
    if mode != "foreground":
        reasons: List[str] = []
        uia_native_hwnd = 0

        # Rung 1: UIA smart_type (when press_enter is False, or when a Win32-safe HWND can receive Enter)
        uia_req: Dict[str, Any] = {
            "op": "smart_type",
            "hwnd": window_id,
            "text": text,
            "clearFirst": clear_first,
        }
        if runtime_id:
            uia_req["runtimeId"] = runtime_id
        if token:
            uia_req["token"] = token
        if sx is not None and sy is not None:
            uia_req["x"] = sx
            uia_req["y"] = sy

        # If press_enter is requested on non-Win32-safe frameworks (e.g. UWP/Chromium), wait to ensure Enter works
        # before letting smart_type mutate text silently without Enter.
        can_use_uia_now = True
        if press_enter:
            pre_target = candidate_hwnd or input_delivery._find_editable_child_hwnd(window_id) or window_id
            if not input_delivery._is_postmessage_safe(pre_target, framework):
                can_use_uia_now = False
                reasons.append(f"press_enter=true cannot be safely delivered in background for framework={framework}.")

        if can_use_uia_now:
            uia_res = ipc.UIA.call(uia_req)
            state._maybe_record_uia_mutating_timeout(window_id, info, uia_res)
            if uia_res.get("action_may_have_executed"):
                raise ActionExecutionError(uia_res)
            if uia_res.get("code") == "password_field_blocked":
                raise SafetyPolicyError(
                    str(uia_res.get("error") or "Refusing to type into a password field."),
                    code="password_field_blocked",
                    window_id=window_id,
                    process_name=str(info.get("process_name") or ""),
                )
            uia_native_hwnd = int(uia_res.get("native_hwnd") or 0)
            if uia_res.get("ok"):
                enter_hwnd = candidate_hwnd or (
                    uia_native_hwnd if (uia_native_hwnd and input_delivery._is_descendant_or_same(uia_native_hwnd, window_id)) else 0
                ) or input_delivery._find_editable_child_hwnd(window_id) or window_id
                if not press_enter or input_delivery._is_postmessage_safe(enter_hwnd, framework):
                    if press_enter:
                        input_delivery._post_vk_stroke(enter_hwnd, 0x0D, window_id=window_id, info=info, action="type_text")
                    overlay.AGENT_CURSOR.pulse(sx, sy)
                    type_out: Dict[str, Any] = {
                        "typed_chars": len(text),
                        "window_id": window_id,
                        "clicked_first": False,
                        "cleared_first": clear_first,
                        "pressed_enter": press_enter,
                        "delivery_used": "background",
                        "channel": "uia_value+postmessage_enter" if press_enter else "uia_value",
                        "uia": {k: v for k, v in uia_res.items() if k != "ok"},
                    }
                    if uia_res.get("async"):
                        type_out["async"] = True
                        type_out["outcome"] = str(uia_res.get("outcome") or "uncertain_async")
                        type_out["requires_reobserve"] = True
                    return type_out
                reasons.append("UIA ValuePattern succeeded, but Enter key cannot be sent in background.")
            else:
                uia_code = str(uia_res.get("code") or "")
                if uia_code not in UIA_CONFIRMED_UNEXECUTED_CODES:
                    raise ActionExecutionError(uia_res)
                reasons.append(uia_res.get("error", uia_code or "no_uia_value_pattern"))

        # Rung 2: Win32 EM_REPLACESEL / WM_CHAR on child HWND
        target_hwnd = 0
        if candidate_hwnd and candidate_hwnd != window_id:
            target_hwnd = candidate_hwnd
        elif uia_native_hwnd and uia_native_hwnd != window_id and input_delivery._is_descendant_or_same(uia_native_hwnd, window_id):
            target_hwnd = uia_native_hwnd
        else:
            target_hwnd = input_delivery._find_editable_child_hwnd(window_id) or candidate_hwnd or window_id

        if security._is_win32_password_edit(target_hwnd):
            raise SafetyPolicyError(
                "Refusing to type into a Win32 ES_PASSWORD field.",
                code="password_field_blocked",
                window_id=window_id,
                process_name=str(info.get("process_name") or ""),
            )

        child_cls = _win_mod._get_window_class(target_hwnd)
        if input_delivery._is_postmessage_safe(target_hwnd, framework):
            if child_cls.lower() not in win32_api._EDIT_CHILD_CLASSES and not clear_first:
                security._assert_focused_not_password(window_id, info)
            ok, chan = input_delivery._post_background_type(
                target_hwnd, text, clear_first, press_enter, window_id=window_id, info=info
            )
            if ok:
                pulse_x, pulse_y = sx, sy
                if pulse_x is None or pulse_y is None:
                    try:
                        tl, tt, tr, tb = _win_mod._get_window_rect_extended(target_hwnd)
                        pulse_x, pulse_y = (tl + tr) // 2, (tt + tb) // 2
                    except Exception:
                        pass
                overlay.AGENT_CURSOR.pulse(pulse_x, pulse_y)
                return {
                    "typed_chars": len(text),
                    "window_id": window_id,
                    "target_hwnd": target_hwnd,
                    "clicked_first": False,
                    "cleared_first": clear_first,
                    "pressed_enter": press_enter,
                    "delivery_used": "background",
                    "channel": chan,
                }
            reasons.append(f"clear_first={clear_first} requires Edit class or UIA ValuePattern (got '{child_cls}').")
        else:
            reasons.append(f"Target class '{child_cls}' (framework={framework}) drops background text input.")

        fallback_reason = " ".join(reasons)
        if mode == "background":
            raise BackgroundUnavailableError(
                action="type_text",
                window_id=window_id,
                process_name=info.get("process_name", ""),
                framework=framework,
                child_class=child_cls,
                reason=fallback_reason,
            )

    # Rung 3 / Explicit foreground SendInput
    security._assert_not_elevated_for_foreground(window_id, info, "type_text")
    if sx is not None and sy is not None:
        pt_info = ipc.UIA.call({"op": "inspect_point", "hwnd": window_id, "x": sx, "y": sy})
        if not pt_info.get("ok"):
            raise SafetyPolicyError(
                f"Failing closed: could not verify target point is not a password field ({pt_info.get('error') or pt_info.get('code') or 'uia_unavailable'}).",
                code="password_field_blocked",
                window_id=window_id,
                process_name=str(info.get("process_name") or ""),
            )
        if pt_info.get("found") and pt_info.get("is_password"):
            raise SafetyPolicyError(
                "Refusing to type into a password field.",
                code="password_field_blocked",
                window_id=window_id,
                process_name=str(info.get("process_name") or ""),
            )

    clicked_first = False
    if el_idx is not None or el_tok is not None or has_xy:
        fg_click_args = dict(args)
        fg_click_args["delivery_mode"] = "foreground"
        fg_click_args["_confirm_action"] = "type_text"
        if type_nonce_verified:
            fg_click_args["_skip_confirmation"] = True
        tools_pointer._exec_click(window_id, info, fg_click_args)
        time.sleep(0.025)
        clicked_first = True
        security._ensure_foreground_belongs_to_target(window_id, info, "type_text")
        security._assert_focused_not_password(window_id, info, global_focus=True)
    else:
        capture._activate_hwnd(window_id)
        security._ensure_foreground_belongs_to_target(window_id, info, "type_text")
        security._assert_focused_not_password(window_id, info, global_focus=True)

    if clear_first:
        input_delivery._send_key_chord([0x11, 0x41])  # Ctrl+A
        time.sleep(0.015)
        input_delivery._send_key_chord([0x08])        # BackSpace
        time.sleep(0.015)

    if text:
        input_delivery._send_unicode_text(text)

    if press_enter:
        time.sleep(0.025)
        input_delivery._send_key_chord([0x0D])        # Return

    res: Dict[str, Any] = {
        "typed_chars": len(text),
        "window_id": window_id,
        "clicked_first": clicked_first,
        "cleared_first": clear_first,
        "pressed_enter": press_enter,
        "delivery_used": "foreground",
        "channel": "send_input",
    }
    if fallback_reason:
        res["fallback_reason"] = fallback_reason
    return res


def _exec_set_value(window_id: int, args: Dict[str, Any], info: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    el_idx = args.get("element_index")
    el_tok = args.get("element_token")
    if el_idx is None and el_tok is None:
        raise ValueError("Provide either element_index or element_token.")
    value = str(args["value"])
    el_dict, runtime_id, token = capture._resolve_element_ref(window_id, el_idx, el_tok)
    if el_dict and el_dict.get("is_password"):
        raise SafetyPolicyError(
            "Refusing to set value on a password input field.",
            code="password_field_blocked",
            window_id=window_id,
            process_name=str((info or {}).get("process_name") or ""),
        )
    req: Dict[str, Any] = {
        "op": "action",
        "hwnd": window_id,
        "action": "set_value",
        "value": value,
    }
    if runtime_id:
        req["runtimeId"] = runtime_id
    if token:
        req["token"] = token
    res = ipc.UIA.call(req)
    state._maybe_record_uia_mutating_timeout(window_id, info, res)
    if not res.get("ok"):
        if res.get("action_may_have_executed"):
            raise ActionExecutionError(res)
        if res.get("code") == "password_field_blocked":
            raise SafetyPolicyError(
                str(res.get("error") or "Password field blocked."),
                code="password_field_blocked",
                window_id=window_id,
                process_name=str((info or {}).get("process_name") or ""),
            )
        raise RuntimeError(res.get("error", "set_value failed"))
    out: Dict[str, Any] = {
        "window_id": window_id,
        "element_index": el_idx,
        "element_token": token,
        "set_value": True,
        "delivery_used": "background",
        "channel": "uia_value",
    }
    if res.get("async"):
        out["async"] = True
        out["outcome"] = str(res.get("outcome") or "uncertain_async")
        out["requires_reobserve"] = True
    return out


def _exec_secondary_action(window_id: int, args: Dict[str, Any], info: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    el_idx = args.get("element_index")
    el_tok = args.get("element_token")
    if el_idx is None and el_tok is None:
        raise ValueError("Provide either element_index or element_token.")
    action = str(args["action"]).strip()
    norm_action = action.lower().replace("-", "_").replace(" ", "_")
    confirm_action_name = f"secondary:{norm_action}"
    policy = security._get_security_policy()
    req_confirm = bool(policy["require_confirmation_for_high_risk"])
    user_confirmed = bool(args.get("confirmed", False))
    confirmation_token = args.get("confirmation_token")
    nonce_verified = not req_confirm

    el_dict, runtime_id, token = capture._resolve_element_ref(window_id, el_idx, el_tok)
    if el_dict and el_dict.get("is_password") and norm_action == "set_value":
        raise SafetyPolicyError(
            "Refusing to set value on a password input field.",
            code="password_field_blocked",
            window_id=window_id,
            process_name=str((info or {}).get("process_name") or ""),
        )

    eff_tok = str(token or "")
    target_key = f"tok:{eff_tok}" if eff_tok else f"rid:{runtime_id}"
    el_name = str(el_dict.get("name") or "") if el_dict else ""
    el_aid = str(el_dict.get("automation_id") or "") if el_dict else ""
    el_ct = str(el_dict.get("control_type") or "") if el_dict else ""

    if req_confirm and norm_action in {"invoke", "toggle", "expand", "collapse", "select"}:
        matched_kw, disp_lbl = security._assess_target_risk(
            window_id,
            el_name,
            automation_id=el_aid,
            control_type=el_ct,
            keywords=policy["high_risk_keywords"],
        )
        if matched_kw:
            security._enforce_or_consume_confirmation(
                confirmed=user_confirmed,
                confirmation_token=confirmation_token,
                window_id=window_id,
                action=confirm_action_name,
                target_key=target_key,
                target_label=disp_lbl,
                matched_keyword=matched_kw,
                process_name=str((info or {}).get("process_name") or ""),
            )
            nonce_verified = True

    req: Dict[str, Any] = {
        "op": "action",
        "hwnd": window_id,
        "action": action,
        "confirmed": nonce_verified,
        "riskKeywords": policy["high_risk_keywords"],
    }
    if runtime_id:
        req["runtimeId"] = runtime_id
    if token:
        req["token"] = token
    if "value" in args and args["value"] is not None:
        req["value"] = str(args["value"])
    res = ipc.UIA.call(req)
    state._maybe_record_uia_mutating_timeout(window_id, info, res)
    if not res.get("ok"):
        if res.get("action_may_have_executed"):
            raise ActionExecutionError(res)
        if res.get("code") == "password_field_blocked":
            raise SafetyPolicyError(
                str(res.get("error") or "Password field blocked."),
                code="password_field_blocked",
                window_id=window_id,
                process_name=str((info or {}).get("process_name") or ""),
            )
        if res.get("code") == "confirmation_required":
            tgt_label = str(res.get("target_label") or el_name)
            if not nonce_verified:
                security._enforce_or_consume_confirmation(
                    confirmed=user_confirmed,
                    confirmation_token=confirmation_token,
                    window_id=window_id,
                    action=confirm_action_name,
                    target_key=target_key,
                    target_label=tgt_label,
                    matched_keyword=str(res.get("matched_keyword") or ""),
                    process_name=str((info or {}).get("process_name") or ""),
                    details={k: v for k, v in res.items() if k != "ok"},
                )
                nonce_verified = True
            req["confirmed"] = True
            res = ipc.UIA.call(req)
            state._maybe_record_uia_mutating_timeout(window_id, info, res)
            if res.get("action_may_have_executed"):
                raise ActionExecutionError(res)
            if not res.get("ok"):
                raise RuntimeError(res.get("error", f"perform_secondary_action '{action}' failed"))
        else:
            raise RuntimeError(res.get("error", f"perform_secondary_action '{action}' failed"))
    res["delivery_used"] = "background"
    res["channel"] = "uia_pattern"
    return res


def tool_press_key(args: Dict[str, Any]) -> Any:
    window_id = int(args["window_id"])
    with state._mutation_guard():
        info = _win_mod._require_target_window(window_id)
        res = _exec_press_key(window_id, info, args)
        state._invalidate_observation(window_id)
        return tools_discovery._maybe_return_state(window_id, args, res)


def tool_type_text(args: Dict[str, Any]) -> Any:
    window_id = int(args["window_id"])
    with state._mutation_guard():
        info = _win_mod._require_target_window(window_id)
        res = _exec_type_text(window_id, info, args)
        state._invalidate_observation(window_id)
        return tools_discovery._maybe_return_state(window_id, args, security._wrap_action_result_untrusted(res))


def tool_set_value(args: Dict[str, Any]) -> Dict[str, Any]:
    window_id = int(args["window_id"])
    with state._mutation_guard():
        info = _win_mod._require_target_window(window_id)
        res = _exec_set_value(window_id, args, info=info)
        state._invalidate_observation(window_id)
        return res


def tool_perform_secondary_action(args: Dict[str, Any]) -> Dict[str, Any]:
    window_id = int(args["window_id"])
    with state._mutation_guard():
        info = _win_mod._require_target_window(window_id)
        res = _exec_secondary_action(window_id, args, info=info)
        state._invalidate_observation(window_id)
        return security._wrap_action_result_untrusted(res)
