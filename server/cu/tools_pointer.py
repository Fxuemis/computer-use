"""Click, scroll, and drag MCP tool implementations and background-first dispatch."""

from __future__ import annotations

import math
import time
from typing import Any, Dict, List, Optional

import win32gui

from .errors import ActionExecutionError, BackgroundUnavailableError, UIA_CONFIRMED_UNEXECUTED_CODES
from . import win32_api
from . import state
from . import ipc
from . import overlay
from . import security
from . import windows as _win_mod
from . import capture
from . import input_delivery
from . import tools_discovery

def _click_screen_point(
    window_id: int,
    info: Dict[str, Any],
    sx: int,
    sy: int,
    button: str = "left",
    click_count: int = 1,
    confirmed: bool = False,
    known_label: str = "",
    confirmation_token: Optional[str] = None,
    confirm_action: str = "click",
    target_key: str = "",
    automation_id: str = "",
    control_type: str = "",
    skip_confirmation: bool = False,
) -> Dict[str, Any]:
    policy = security._get_security_policy()
    if not skip_confirmation and policy["require_confirmation_for_high_risk"]:
        label = (known_label or "").strip()
        aid = (automation_id or "").strip()
        ct = (control_type or "").strip()
        tok_from_pt = ""
        if not label and not aid:
            child_hwnd = input_delivery._child_window_at_screen_point(window_id, sx, sy)
            if child_hwnd and child_hwnd != window_id:
                try:
                    label = win32gui.GetWindowText(child_hwnd) or ""
                except Exception:
                    label = ""
            if not label:
                pt_info = ipc.UIA.call({"op": "inspect_point", "hwnd": window_id, "x": sx, "y": sy})
                if pt_info.get("ok") and pt_info.get("found"):
                    label = str(pt_info.get("name") or "")
                    aid = aid or str(pt_info.get("automation_id") or "")
                    ct = ct or str(pt_info.get("control_type") or "")
                    tok_from_pt = str(pt_info.get("token") or "")
        matched_kw, disp_lbl = security._assess_target_risk(
            window_id,
            label,
            automation_id=aid,
            control_type=ct,
            keywords=policy["high_risk_keywords"],
        )
        if matched_kw:
            eff_tkey = target_key or (f"tok:{tok_from_pt}" if tok_from_pt else f"xy:{sx},{sy}")
            security._enforce_or_consume_confirmation(
                confirmed=bool(confirmed),
                confirmation_token=confirmation_token,
                window_id=window_id,
                action=confirm_action,
                target_key=eff_tkey,
                target_label=disp_lbl,
                matched_keyword=matched_kw,
                process_name=str(info.get("process_name") or ""),
            )

    btn = str(button).strip().lower()
    count = max(1, min(int(click_count), 3))
    btn_map = {
        "left": (win32_api.MOUSEEVENTF_LEFTDOWN, win32_api.MOUSEEVENTF_LEFTUP),
        "l": (win32_api.MOUSEEVENTF_LEFTDOWN, win32_api.MOUSEEVENTF_LEFTUP),
        "right": (win32_api.MOUSEEVENTF_RIGHTDOWN, win32_api.MOUSEEVENTF_RIGHTUP),
        "r": (win32_api.MOUSEEVENTF_RIGHTDOWN, win32_api.MOUSEEVENTF_RIGHTUP),
        "middle": (win32_api.MOUSEEVENTF_MIDDLEDOWN, win32_api.MOUSEEVENTF_MIDDLEUP),
        "m": (win32_api.MOUSEEVENTF_MIDDLEDOWN, win32_api.MOUSEEVENTF_MIDDLEUP),
    }
    if btn not in btn_map:
        raise ValueError(f"Unsupported mouse_button '{btn}'. Use left, right, or middle.")
    down_flag, up_flag = btn_map[btn]

    security._assert_not_elevated_for_foreground(window_id, info, confirm_action)
    security._ensure_point_belongs_to_target(window_id, info["pid"], sx, sy)
    win32_api.user32.SetCursorPos(sx, sy)
    events: List[win32_api.INPUT] = [input_delivery._mouse_input(win32_api.MOUSEEVENTF_MOVE | win32_api.MOUSEEVENTF_ABSOLUTE | win32_api.MOUSEEVENTF_VIRTUALDESK, sx, sy)]
    for _ in range(count):
        events.append(input_delivery._mouse_input(down_flag))
        events.append(input_delivery._mouse_input(up_flag))
    input_delivery._send_inputs(events)
    return {
        "clicked": {"window_id": window_id, "screen_x": sx, "screen_y": sy, "button": btn, "count": count},
        "delivery_used": "foreground",
        "channel": "send_input",
    }


def _dispatch_click_point(
    window_id: int,
    info: Dict[str, Any],
    sx: Optional[int],
    sy: Optional[int],
    button: str = "left",
    click_count: int = 1,
    delivery_mode: str = "background",
    runtime_id: Optional[List[int]] = None,
    token: Optional[str] = None,
    strict: bool = False,
    confirmed: bool = False,
    known_label: str = "",
    confirmation_token: Optional[str] = None,
    confirm_action: str = "click",
    automation_id: str = "",
    control_type: str = "",
    target_inspected: bool = False,
    skip_confirmation: bool = False,
) -> Dict[str, Any]:
    btn = str(button).strip().lower()
    count = max(1, min(int(click_count), 3))
    mode = capture._normalize_delivery_mode(delivery_mode)
    framework = info.get("framework", "unknown")
    policy = security._get_security_policy()
    req_confirm = bool(policy["require_confirmation_for_high_risk"])
    risk_keywords = policy["high_risk_keywords"]
    nonce_verified = (not req_confirm) or bool(skip_confirmation)

    if btn not in {"left", "l", "right", "r", "middle", "m"}:
        raise ValueError(f"Unsupported mouse_button '{btn}'. Use left, right, or middle.")

    eff_label = known_label
    eff_aid = automation_id
    eff_ct = control_type
    eff_token = token or ""

    if req_confirm and not nonce_verified:
        if not target_inspected and not eff_label and not eff_aid and sx is not None and sy is not None:
            pt_info = ipc.UIA.call({"op": "inspect_point", "hwnd": window_id, "x": sx, "y": sy})
            if pt_info.get("ok") and pt_info.get("found"):
                eff_label = str(pt_info.get("name") or "")
                eff_aid = eff_aid or str(pt_info.get("automation_id") or "")
                eff_ct = eff_ct or str(pt_info.get("control_type") or "")
                eff_token = eff_token or str(pt_info.get("token") or "")

        eff_tkey = (
            f"tok:{eff_token}"
            if eff_token
            else (f"xy:{sx},{sy}" if sx is not None and sy is not None else f"lbl:{security._canonical_confirm_label(eff_label)}")
        )
        matched_kw, disp_lbl = security._assess_target_risk(
            window_id,
            eff_label,
            automation_id=eff_aid,
            control_type=eff_ct,
            keywords=risk_keywords,
        )
        if matched_kw:
            security._enforce_or_consume_confirmation(
                confirmed=bool(confirmed),
                confirmation_token=confirmation_token,
                window_id=window_id,
                action=confirm_action,
                target_key=eff_tkey,
                target_label=disp_lbl,
                matched_keyword=matched_kw,
                process_name=str(info.get("process_name") or ""),
            )
            nonce_verified = True
    else:
        eff_tkey = f"tok:{eff_token}" if eff_token else (f"xy:{sx},{sy}" if sx is not None and sy is not None else "")

    if mode == "foreground":
        if sx is None or sy is None:
            raise ValueError("Foreground click requires resolved coordinates; call get_window_state first.")
        return _click_screen_point(
            window_id,
            info,
            sx,
            sy,
            btn,
            count,
            confirmed=bool(confirmed),
            known_label=eff_label,
            confirmation_token=confirmation_token,
            confirm_action=confirm_action,
            target_key=eff_tkey,
            automation_id=eff_aid,
            control_type=eff_ct,
            skip_confirmation=nonce_verified,
        )

    reasons: List[str] = []
    uia_native_hwnd = 0

    # Rung 1: UIA smart_click for left single clicks
    if btn in {"left", "l"} and count == 1:
        uia_req: Dict[str, Any] = {
            "op": "smart_click",
            "hwnd": window_id,
            "strict": bool(strict),
            "confirmed": nonce_verified,
            "riskKeywords": risk_keywords,
        }
        if runtime_id:
            uia_req["runtimeId"] = runtime_id
        if token:
            uia_req["token"] = token
        if sx is not None and sy is not None:
            uia_req["x"] = sx
            uia_req["y"] = sy
        uia_res = ipc.UIA.call(uia_req)
        state._maybe_record_uia_mutating_timeout(window_id, info, uia_res)
        if uia_res.get("action_may_have_executed"):
            raise ActionExecutionError(uia_res)
        if uia_res.get("code") == "confirmation_required":
            tgt_label = str(uia_res.get("target_label") or eff_label)
            tgt_tok = str(uia_res.get("token") or eff_token)
            tgt_key = f"tok:{tgt_tok}" if tgt_tok else eff_tkey
            if not nonce_verified:
                security._enforce_or_consume_confirmation(
                    confirmed=bool(confirmed),
                    confirmation_token=confirmation_token,
                    window_id=window_id,
                    action=confirm_action,
                    target_key=tgt_key,
                    target_label=tgt_label,
                    matched_keyword=str(uia_res.get("matched_keyword") or ""),
                    process_name=str(info.get("process_name") or ""),
                    details={k: v for k, v in uia_res.items() if k != "ok"},
                )
                nonce_verified = True
            uia_req["confirmed"] = True
            uia_res = ipc.UIA.call(uia_req)
            state._maybe_record_uia_mutating_timeout(window_id, info, uia_res)
            if uia_res.get("action_may_have_executed"):
                raise ActionExecutionError(uia_res)
        if uia_res.get("ok"):
            overlay.AGENT_CURSOR.pulse(sx, sy)
            click_out: Dict[str, Any] = {
                "clicked": {
                    "window_id": window_id,
                    "screen_x": sx,
                    "screen_y": sy,
                    "button": btn,
                    "count": count,
                    "element_token": uia_res.get("token") or token,
                },
                "delivery_used": "background",
                "channel": uia_res.get("channel", "uia_invoke"),
                "uia": {k: v for k, v in uia_res.items() if k != "ok"},
            }
            if uia_res.get("async"):
                click_out["async"] = True
                click_out["outcome"] = str(uia_res.get("outcome") or "uncertain_async")
                click_out["requires_reobserve"] = True
            return click_out
        if strict:
            raise ActionExecutionError({**uia_res, "strict": True})
        uia_code = str(uia_res.get("code") or "")
        if uia_code not in UIA_CONFIRMED_UNEXECUTED_CODES:
            raise ActionExecutionError(uia_res)
        if not eff_label and uia_res.get("name"):
            eff_label = str(uia_res.get("name") or "")
        if not eff_aid and uia_res.get("automation_id"):
            eff_aid = str(uia_res.get("automation_id") or "")
        uia_native_hwnd = int(uia_res.get("native_hwnd") or 0)
        reasons.append(uia_res.get("error", uia_res.get("code", "uia_unavailable")))
    else:
        if strict:
            raise ValueError("strict=true only supports left single click via UIA smart_click.")
        reasons.append(f"UIA smart_click only handles left single clicks (got button={btn}, count={count}).")

    # Rung 2: Win32 child HWND PostMessageW
    child_cls = info.get("window_class", "")
    if sx is not None and sy is not None:
        target_hwnd = input_delivery._child_window_at_screen_point(window_id, sx, sy)
        if target_hwnd == window_id and uia_native_hwnd and input_delivery._is_descendant_or_same(uia_native_hwnd, window_id):
            target_hwnd = uia_native_hwnd
        child_cls = _win_mod._get_window_class(target_hwnd)
        if input_delivery._is_postmessage_safe(target_hwnd, framework):
            if req_confirm and not nonce_verified:
                label = (eff_label or "").strip()
                aid = (eff_aid or "").strip()
                ct = (eff_ct or "").strip()
                tok_r2 = eff_token
                if not label and target_hwnd and target_hwnd != window_id:
                    try:
                        label = win32gui.GetWindowText(target_hwnd) or ""
                    except Exception:
                        label = ""
                if not label and not aid:
                    pt_info = ipc.UIA.call({"op": "inspect_point", "hwnd": window_id, "x": sx, "y": sy})
                    if pt_info.get("ok") and pt_info.get("found"):
                        label = str(pt_info.get("name") or "")
                        aid = aid or str(pt_info.get("automation_id") or "")
                        ct = ct or str(pt_info.get("control_type") or "")
                        tok_r2 = tok_r2 or str(pt_info.get("token") or "")
                matched_kw, disp_lbl = security._assess_target_risk(
                    window_id,
                    label,
                    automation_id=aid,
                    control_type=ct,
                    keywords=risk_keywords,
                )
                if matched_kw:
                    r2_tkey = f"tok:{tok_r2}" if tok_r2 else f"xy:{sx},{sy}"
                    security._enforce_or_consume_confirmation(
                        confirmed=bool(confirmed),
                        confirmation_token=confirmation_token,
                        window_id=window_id,
                        action=confirm_action,
                        target_key=r2_tkey,
                        target_label=disp_lbl,
                        matched_keyword=matched_kw,
                        process_name=str(info.get("process_name") or ""),
                    )
                    nonce_verified = True
            input_delivery._post_background_click(target_hwnd, sx, sy, btn, count, window_id=window_id, info=info)
            overlay.AGENT_CURSOR.pulse(sx, sy)
            return {
                "clicked": {
                    "window_id": window_id,
                    "target_hwnd": target_hwnd,
                    "screen_x": sx,
                    "screen_y": sy,
                    "button": btn,
                    "count": count,
                },
                "delivery_used": "background",
                "channel": "win32_postmessage",
            }
        reasons.append(f"Window/child class '{child_cls}' (framework={framework}) drops background PostMessage clicks.")
    else:
        reasons.append("No screen coordinates available for Win32 PostMessage fallback.")

    reason_str = " ".join(reasons)
    if mode == "background":
        raise BackgroundUnavailableError(
            action="click",
            window_id=window_id,
            process_name=info.get("process_name", ""),
            framework=framework,
            child_class=child_cls,
            reason=reason_str,
        )

    if sx is None or sy is None:
        raise RuntimeError(f"Auto foreground fallback failed without coordinates: {reason_str}")
    res = _click_screen_point(
        window_id,
        info,
        sx,
        sy,
        btn,
        count,
        confirmed=bool(confirmed),
        known_label=eff_label,
        confirmation_token=confirmation_token,
        confirm_action=confirm_action,
        target_key=eff_tkey,
        automation_id=eff_aid,
        control_type=eff_ct,
        skip_confirmation=nonce_verified,
    )
    res["fallback_reason"] = reason_str
    return res


def _exec_click_text(window_id: int, info: Dict[str, Any], args: Dict[str, Any]) -> Dict[str, Any]:
    query = str(args.get("text", "")).strip()
    if not query:
        raise ValueError("'text' must be a non-empty string.")
    exact = bool(args.get("exact", False))
    match_index = int(args.get("match_index", 0))
    region = args.get("region")
    offset_x = int(args.get("offset_x", 0))
    offset_y = int(args.get("offset_y", 0))
    use_uia = bool(args.get("use_uia", True))
    use_ocr = bool(args.get("use_ocr", True))
    strict = bool(args.get("strict", False))
    confirmed = bool(args.get("confirmed", False))
    ocr_lang = args.get("ocr_lang")
    mode = capture._normalize_delivery_mode(args.get("delivery_mode"))
    capture_backend = capture._normalize_capture_backend(args.get("capture_backend"))
    allow_fg_cap = mode != "background"
    timeout = max(0.0, min(float(args.get("timeout_seconds", args.get("timeout", 2.5))), 15.0))
    deadline = time.time() + timeout
    proc_name = str(info.get("process_name") or "")

    obs = state.OBSERVATIONS.setdefault(window_id, state.WindowObservation(window_id=window_id))
    state._check_cancelled()
    match = capture._find_text_in_window(
        window_id,
        query,
        exact=exact,
        match_index=match_index,
        region=region,
        use_uia=use_uia,
        use_ocr=use_ocr,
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
            match_index=match_index,
            region=region,
            use_uia=use_uia,
            use_ocr=use_ocr,
            pre_captured=(raw_im, bounds, fp),
            allow_foreground_fallback=allow_fg_cap,
            capture_backend=capture_backend,
            ocr_lang=ocr_lang,
            process_name=proc_name,
        )
        last_fp = obs.last_fingerprint or fp

    if match is None:
        raise LookupError(f"Text '{query}' not found in window {window_id} (region={region}).")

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

    res = _dispatch_click_point(
        window_id,
        info,
        sx,
        sy,
        args.get("mouse_button", "left"),
        args.get("click_count", 1),
        delivery_mode=mode,
        runtime_id=runtime_id,
        token=tok,
        strict=strict,
        confirmed=confirmed,
        known_label=str(match.get("matched_text") or query),
        confirmation_token=args.get("confirmation_token"),
        confirm_action=str(args.get("_confirm_action") or "click"),
        automation_id=aid,
        control_type=ct,
        target_inspected=inspected,
        skip_confirmation=bool(args.get("_skip_confirmation", False)),
    )
    res["match"] = match
    return res


def _exec_click(window_id: int, info: Dict[str, Any], args: Dict[str, Any]) -> Dict[str, Any]:
    if (
        args.get("text") is not None
        and args.get("element_index") is None
        and args.get("element_token") is None
        and args.get("x") is None
    ):
        return _exec_click_text(window_id, info, args)

    mode = capture._normalize_delivery_mode(args.get("delivery_mode"))
    strict = bool(args.get("strict", False))
    confirmed = bool(args.get("confirmed", False))
    el_idx = args.get("element_index")
    el_tok = args.get("element_token")
    runtime_id: Optional[List[int]] = None
    token: Optional[str] = None
    sx: Optional[int] = None
    sy: Optional[int] = None
    known_label = ""
    aid = ""
    ct = ""
    inspected = False

    if el_idx is not None or el_tok is not None:
        el_dict, runtime_id, token = capture._resolve_element_ref(window_id, el_idx, el_tok)
        inspected = True
        if el_dict:
            known_label = str(el_dict.get("name") or "")
            aid = str(el_dict.get("automation_id") or "")
            ct = str(el_dict.get("control_type") or "")
        if el_dict and el_dict.get("rect") and len(el_dict["rect"]) == 4:
            r = el_dict["rect"]
            sx = int(round((r[0] + r[2]) / 2.0))
            sy = int(round((r[1] + r[3]) / 2.0))
        elif mode == "foreground":
            raise ValueError(
                f"Element '{el_tok or el_idx}' has no cached coordinates for foreground click; call get_window_state(include_text=true) first."
            )
    else:
        sx, sy = capture._resolve_screen_point(
            window_id,
            args.get("x"),
            args.get("y"),
            None,
            args.get("screenshot_id"),
            None,
        )

    return _dispatch_click_point(
        window_id,
        info,
        sx,
        sy,
        args.get("mouse_button", "left"),
        args.get("click_count", 1),
        delivery_mode=mode,
        runtime_id=runtime_id,
        token=token,
        strict=strict,
        confirmed=confirmed,
        known_label=known_label,
        confirmation_token=args.get("confirmation_token"),
        confirm_action=str(args.get("_confirm_action") or "click"),
        automation_id=aid,
        control_type=ct,
        target_inspected=inspected,
        skip_confirmation=bool(args.get("_skip_confirmation", False)),
    )


def _exec_scroll(window_id: int, info: Dict[str, Any], args: Dict[str, Any]) -> Dict[str, Any]:
    mode = capture._normalize_delivery_mode(args.get("delivery_mode"))
    framework = info.get("framework", "unknown")
    scroll_x = int(args.get("scroll_x", 0))
    scroll_y = int(args.get("scroll_y", 0))

    el_idx = args.get("element_index")
    el_tok = args.get("element_token")
    runtime_id: Optional[List[int]] = None
    token: Optional[str] = None
    sx: Optional[int] = None
    sy: Optional[int] = None

    if el_idx is not None or el_tok is not None:
        el_dict, runtime_id, token = capture._resolve_element_ref(window_id, el_idx, el_tok)
        if el_dict and el_dict.get("rect") and len(el_dict["rect"]) == 4:
            r = el_dict["rect"]
            sx = int(round((r[0] + r[2]) / 2.0))
            sy = int(round((r[1] + r[3]) / 2.0))
    elif args.get("x") is not None and args.get("y") is not None:
        sx, sy = capture._resolve_screen_point(
            window_id, args.get("x"), args.get("y"), None, args.get("screenshot_id"), None
        )
    else:
        el, et, er, eb = _win_mod._get_window_rect_extended(window_id)
        sx = (el + er) // 2
        sy = (et + eb) // 2

    if mode == "foreground":
        if sx is None or sy is None:
            raise ValueError("Foreground scroll requires resolved coordinates.")
        security._assert_not_elevated_for_foreground(window_id, info, "scroll")
        security._ensure_point_belongs_to_target(window_id, info["pid"], sx, sy)
        win32_api.user32.SetCursorPos(sx, sy)
        events: List[win32_api.INPUT] = [input_delivery._mouse_input(win32_api.MOUSEEVENTF_MOVE | win32_api.MOUSEEVENTF_ABSOLUTE | win32_api.MOUSEEVENTF_VIRTUALDESK, sx, sy)]
        if scroll_y != 0:
            events.append(input_delivery._mouse_input(win32_api.MOUSEEVENTF_WHEEL, mouse_data=-scroll_y))
        if scroll_x != 0:
            events.append(input_delivery._mouse_input(win32_api.MOUSEEVENTF_HWHEEL, mouse_data=scroll_x))
        input_delivery._send_inputs(events)
        return {
            "scrolled": {"window_id": window_id, "screen_x": sx, "screen_y": sy, "scroll_x": scroll_x, "scroll_y": scroll_y},
            "delivery_used": "foreground",
            "channel": "send_input",
        }

    # Rung 1: UIA smart_scroll
    uia_req: Dict[str, Any] = {
        "op": "smart_scroll",
        "hwnd": window_id,
        "scrollX": scroll_x,
        "scrollY": scroll_y,
    }
    if runtime_id:
        uia_req["runtimeId"] = runtime_id
    if token:
        uia_req["token"] = token
    if sx is not None and sy is not None:
        uia_req["x"] = sx
        uia_req["y"] = sy
    uia_res = ipc.UIA.call(uia_req)
    if uia_res.get("action_may_have_executed"):
        raise ActionExecutionError(uia_res)
    if uia_res.get("ok"):
        overlay.AGENT_CURSOR.pulse(sx, sy)
        return {
            "scrolled": {"window_id": window_id, "screen_x": sx, "screen_y": sy, "scroll_x": scroll_x, "scroll_y": scroll_y},
            "delivery_used": "background",
            "channel": uia_res.get("channel", "uia_scroll"),
            "uia": {k: v for k, v in uia_res.items() if k != "ok"},
        }

    uia_native_hwnd = int(uia_res.get("native_hwnd") or 0)
    reason_uia = uia_res.get("error", uia_res.get("code", "no_uia_scroll_pattern"))

    # Rung 2: Win32 PostMessageW WM_MOUSEWHEEL / WM_MOUSEHWHEEL
    child_cls = info.get("window_class", "")
    if sx is not None and sy is not None:
        target_hwnd = input_delivery._child_window_at_screen_point(window_id, sx, sy)
        if target_hwnd == window_id and uia_native_hwnd and input_delivery._is_descendant_or_same(uia_native_hwnd, window_id):
            target_hwnd = uia_native_hwnd
        child_cls = _win_mod._get_window_class(target_hwnd)
        if input_delivery._is_postmessage_safe(target_hwnd, framework):
            input_delivery._post_background_scroll(target_hwnd, sx, sy, scroll_x, scroll_y, window_id=window_id, info=info)
            overlay.AGENT_CURSOR.pulse(sx, sy)
            return {
                "scrolled": {"window_id": window_id, "target_hwnd": target_hwnd, "screen_x": sx, "screen_y": sy, "scroll_x": scroll_x, "scroll_y": scroll_y},
                "delivery_used": "background",
                "channel": "win32_postmessage",
            }
        reason_str = f"{reason_uia}; child class '{child_cls}' (framework={framework}) drops background wheel messages."
    else:
        reason_str = f"{reason_uia}; no coordinates available for Win32 wheel message."

    if mode == "background":
        raise BackgroundUnavailableError(
            action="scroll",
            window_id=window_id,
            process_name=info.get("process_name", ""),
            framework=framework,
            child_class=child_cls,
            reason=reason_str,
        )

    if sx is None or sy is None:
        el, et, er, eb = _win_mod._get_window_rect_extended(window_id)
        sx, sy = (el + er) // 2, (et + eb) // 2
    security._assert_not_elevated_for_foreground(window_id, info, "scroll")
    security._ensure_point_belongs_to_target(window_id, info["pid"], sx, sy)
    win32_api.user32.SetCursorPos(sx, sy)
    events = [input_delivery._mouse_input(win32_api.MOUSEEVENTF_MOVE | win32_api.MOUSEEVENTF_ABSOLUTE | win32_api.MOUSEEVENTF_VIRTUALDESK, sx, sy)]
    if scroll_y != 0:
        events.append(input_delivery._mouse_input(win32_api.MOUSEEVENTF_WHEEL, mouse_data=-scroll_y))
    if scroll_x != 0:
        events.append(input_delivery._mouse_input(win32_api.MOUSEEVENTF_HWHEEL, mouse_data=scroll_x))
    input_delivery._send_inputs(events)
    return {
        "scrolled": {"window_id": window_id, "screen_x": sx, "screen_y": sy, "scroll_x": scroll_x, "scroll_y": scroll_y},
        "delivery_used": "foreground",
        "channel": "send_input",
        "fallback_reason": reason_str,
    }


def _exec_drag(window_id: int, info: Dict[str, Any], args: Dict[str, Any]) -> Dict[str, Any]:
    mode = capture._normalize_delivery_mode(args.get("delivery_mode"))
    framework = info.get("framework", "unknown")
    shot_id = args.get("screenshot_id")
    sx1, sy1 = capture._resolve_screen_point(window_id, args["from_x"], args["from_y"], None, shot_id)
    sx2, sy2 = capture._resolve_screen_point(window_id, args["to_x"], args["to_y"], None, shot_id)
    duration_ms = max(0, min(int(args.get("duration_ms", 64)), 2000))

    policy = security._get_security_policy()
    if policy["require_confirmation_for_high_risk"]:
        kw_list = policy["high_risk_keywords"]
        for end_role, px, py in (("from", sx1, sy1), ("to", sx2, sy2)):
            lbl, aid, ct = security._inspect_point_label_for_risk(window_id, px, py)
            matched_kw, disp_lbl = security._assess_target_risk(
                window_id,
                lbl,
                automation_id=aid,
                control_type=ct,
                keywords=kw_list,
            )
            if matched_kw:
                security._enforce_or_consume_confirmation(
                    confirmed=bool(args.get("confirmed", False)),
                    confirmation_token=args.get("confirmation_token"),
                    window_id=window_id,
                    action="drag",
                    target_key=f"drag:{sx1},{sy1}->{sx2},{sy2}",
                    target_label=f"{end_role}:{disp_lbl}",
                    matched_keyword=matched_kw,
                    process_name=str(info.get("process_name") or ""),
                )
                break

    fallback_reason = ""
    if mode != "foreground":
        target_hwnd = input_delivery._child_window_at_screen_point(window_id, sx1, sy1)
        child_cls = _win_mod._get_window_class(target_hwnd)
        if input_delivery._is_postmessage_safe(target_hwnd, framework) and framework != "wpf":
            input_delivery._post_background_drag(target_hwnd, sx1, sy1, sx2, sy2, duration_ms, window_id=window_id, info=info)
            overlay.AGENT_CURSOR.pulse(sx2, sy2)
            return {
                "dragged": {"window_id": window_id, "target_hwnd": target_hwnd, "from": [sx1, sy1], "to": [sx2, sy2]},
                "delivery_used": "background",
                "channel": "win32_postmessage",
            }
        fallback_reason = f"Window/child class '{child_cls}' (framework={framework}) does not reliably support background drag."
        if mode == "background":
            raise BackgroundUnavailableError(
                action="drag",
                window_id=window_id,
                process_name=info.get("process_name", ""),
                framework=framework,
                child_class=child_cls,
                reason=fallback_reason,
            )

    security._assert_not_elevated_for_foreground(window_id, info, "drag")
    security._ensure_point_belongs_to_target(window_id, info["pid"], sx1, sy1)
    steps = max(4, min(16, duration_ms // 8 if duration_ms > 0 else 8))
    step_sleep = (duration_ms / 1000.0 / steps) if duration_ms > 0 else 0.008

    win32_api.user32.SetCursorPos(sx1, sy1)
    input_delivery._send_inputs([
        input_delivery._mouse_input(win32_api.MOUSEEVENTF_MOVE | win32_api.MOUSEEVENTF_ABSOLUTE | win32_api.MOUSEEVENTF_VIRTUALDESK, sx1, sy1),
        input_delivery._mouse_input(win32_api.MOUSEEVENTF_LEFTDOWN),
    ])
    for i in range(1, steps + 1):
        t = i / float(steps)
        eased = 0.5 - 0.5 * math.cos(math.pi * t)
        ix = int(round(sx1 + (sx2 - sx1) * eased))
        iy = int(round(sy1 + (sy2 - sy1) * eased))
        input_delivery._send_inputs([input_delivery._mouse_input(win32_api.MOUSEEVENTF_MOVE | win32_api.MOUSEEVENTF_ABSOLUTE | win32_api.MOUSEEVENTF_VIRTUALDESK, ix, iy)])
        if step_sleep > 0:
            time.sleep(step_sleep)
    input_delivery._send_inputs([input_delivery._mouse_input(win32_api.MOUSEEVENTF_LEFTUP)])
    res: Dict[str, Any] = {
        "dragged": {"window_id": window_id, "from": [sx1, sy1], "to": [sx2, sy2]},
        "delivery_used": "foreground",
        "channel": "send_input",
    }
    if fallback_reason:
        res["fallback_reason"] = fallback_reason
    return res


def tool_click(args: Dict[str, Any]) -> Any:
    window_id = int(args["window_id"])
    with state._mutation_guard():
        info = _win_mod._require_target_window(window_id)
        res = _exec_click(window_id, info, args)
        state._invalidate_observation(window_id)
        return tools_discovery._maybe_return_state(window_id, args, security._wrap_action_result_untrusted(res))


def tool_click_text(args: Dict[str, Any]) -> Any:
    window_id = int(args["window_id"])
    with state._mutation_guard():
        info = _win_mod._require_target_window(window_id)
        res = _exec_click_text(window_id, info, args)
        state._invalidate_observation(window_id)
        return tools_discovery._maybe_return_state(window_id, args, security._wrap_action_result_untrusted(res))


def tool_drag(args: Dict[str, Any]) -> Any:
    window_id = int(args["window_id"])
    with state._mutation_guard():
        info = _win_mod._require_target_window(window_id)
        res = _exec_drag(window_id, info, args)
        state._invalidate_observation(window_id)
        return tools_discovery._maybe_return_state(window_id, args, res)


def tool_scroll(args: Dict[str, Any]) -> Any:
    window_id = int(args["window_id"])
    with state._mutation_guard():
        info = _win_mod._require_target_window(window_id)
        res = _exec_scroll(window_id, info, args)
        state._invalidate_observation(window_id)
        return tools_discovery._maybe_return_state(window_id, args, res)
