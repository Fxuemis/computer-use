"""Discovery, launch, observation, and diagnostic MCP tool implementations."""

from __future__ import annotations

import ctypes.wintypes as wt
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import psutil
from PIL import Image

from .errors import SafetyPolicyError
from . import win32_api
from . import state
from . import ipc
from . import security
from . import windows as _win_mod
from . import capture

def tool_list_windows(args: Dict[str, Any]) -> Dict[str, Any]:
    desktop = _win_mod._current_desktop_name()
    windows = [security._copy_window_with_wrapped_title(w) for w in _win_mod._enumerate_windows()]
    out: Dict[str, Any] = {
        "desktop": desktop,
        "count": len(windows),
        "windows": windows,
    }
    if desktop and desktop.lower() != "default":
        out["warning"] = (
            f"MCP process is running on isolated desktop '{desktop}', not 'Default'; "
            "interactive user windows are hidden from isolated desktops."
        )
    return out


def tool_list_apps(args: Dict[str, Any]) -> Dict[str, Any]:
    desktop = _win_mod._current_desktop_name()
    windows = _win_mod._enumerate_windows()
    include_installed = bool(args.get("include_installed", True))

    by_key: Dict[str, Dict[str, Any]] = {}
    for w in windows:
        key = (w.get("process_name") or w.get("app") or "").lower()
        entry = by_key.setdefault(
            key,
            {
                "id": w["app"],
                "displayName": w.get("process_name", ""),
                "isRunning": True,
                "blocked_for_input": w.get("blocked_for_input", False),
                "windows": [],
            },
        )
        entry["windows"].append({
            "id": w["id"],
            "app": w["app"],
            "title": security._wrap_untrusted_ui_text(str(w["title"])) if w.get("title") else "",
            "framework": w.get("framework", "unknown"),
            "bounds": w["bounds"],
            "is_minimized": w["is_minimized"],
            "is_foreground": w["is_foreground"],
        })

    if include_installed:
        for sa in _win_mod._get_start_apps():
            name_low = sa["displayName"].lower()
            if name_low not in by_key and f"{name_low}.exe" not in by_key:
                by_key[f"start:{sa['appId']}"] = {
                    "id": sa["appId"],
                    "displayName": sa["displayName"],
                    "isRunning": False,
                    "windows": [],
                }

    apps = sorted(by_key.values(), key=lambda a: (not a["isRunning"], (a.get("displayName") or "").lower()))
    out: Dict[str, Any] = {"desktop": desktop, "count": len(apps), "apps": apps[:150]}
    if desktop and desktop.lower() != "default":
        out["warning"] = (
            f"MCP process is running on isolated desktop '{desktop}', not 'Default'."
        )
    return out


def tool_get_window(args: Dict[str, Any]) -> Dict[str, Any]:
    window_id = int(args["window_id"])
    return security._copy_window_with_wrapped_title(_win_mod._require_target_window(window_id))


def tool_launch_app(args: Dict[str, Any]) -> Dict[str, Any]:
    app = str(args["app"]).strip()
    if not app:
        raise ValueError("'app' must be a non-empty .exe path, process name, or Start Menu AppUserModelID.")

    policy = security._assert_policy_valid()
    blocked_procs = set(policy["blocked_process_names"]) | security.BLOCKED_LAUNCH_INTERPRETERS
    allowed_apps = policy["allowed_launch_apps"]
    allowed_arg_apps = policy["allowed_launch_arg_apps"]

    raw_args = args.get("args")
    launch_args: List[str] = []
    if raw_args is not None:
        if not isinstance(raw_args, list):
            raise ValueError("'args' must be a list of command-line argument strings.")
        launch_args = [str(a) for a in raw_args]

    background = bool(args.get("background", False))
    with state._mutation_guard():
        prev_fg = win32_api._get_foreground_hwnd() if background else 0
        before_ids = {w["id"] for w in _win_mod._enumerate_windows()}

        si: Optional[subprocess.STARTUPINFO] = None
        if background:
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            si.wShowWindow = win32_api.SW_SHOWNOACTIVATE

        resolved_exe = _win_mod._resolve_exe_path(app)
        if resolved_exe is None and Path(app).suffix.lower() in security.BLOCKED_LAUNCH_EXTENSIONS:
            raise SafetyPolicyError(
                f"Safety policy forbids launching script/installer extension '{Path(app).suffix.lower()}'.",
                code="blocked_by_policy",
                process_name=Path(app).name.lower(),
            )

        if resolved_exe is not None:
            real_path = Path(os.path.realpath(resolved_exe))
            ext_low = real_path.suffix.lower()
            real_name = real_path.name.lower()
            real_norm = os.path.normcase(os.path.abspath(str(real_path))).lower()
            orig_name = Path(resolved_exe).name.lower()

            if ext_low in security.BLOCKED_LAUNCH_EXTENSIONS or ext_low != ".exe":
                raise SafetyPolicyError(
                    f"Safety policy forbids launching non-executable or script path '{real_path}'.",
                    code="blocked_by_policy",
                    process_name=real_name,
                )
            if real_name in blocked_procs or orig_name in blocked_procs:
                raise SafetyPolicyError(
                    f"Safety policy forbids launching blocked app, interpreter, or system launcher '{real_name}'.",
                    code="blocked_by_policy",
                    process_name=real_name,
                )
            if real_name not in allowed_apps and real_norm not in allowed_apps:
                raise SafetyPolicyError(
                    f"Executable '{real_path}' is not in policy 'allowed_launch_apps'; add it to policy.json or launch a Start Menu AppUserModelID.",
                    code="blocked_by_policy",
                    process_name=real_name,
                )
            if launch_args and real_name not in allowed_arg_apps and real_norm not in allowed_arg_apps:
                raise SafetyPolicyError(
                    f"Passing command-line args to '{real_name}' requires listing it in policy 'allowed_launch_arg_apps'.",
                    code="blocked_by_policy",
                    process_name=real_name,
                )
            subprocess.Popen([str(real_path), *launch_args], startupinfo=si)
        else:
            # Non-filesystem identifier: ONLY allow verified Start Menu AppUserModelID / DisplayName entries.
            suffix_low = Path(app).suffix.lower()
            if suffix_low in security.BLOCKED_LAUNCH_EXTENSIONS:
                raise SafetyPolicyError(
                    f"Safety policy forbids launching script/installer file '{app}'.",
                    code="blocked_by_policy",
                    process_name=Path(app).name.lower(),
                )
            start_entry = _win_mod._match_start_app(app)
            if not start_entry:
                raise SafetyPolicyError(
                    f"'{app}' is neither a verified Start Menu AppUserModelID nor an allowlisted executable in policy.json.",
                    code="blocked_by_policy",
                    process_name=os.path.basename(app).lower(),
                )
            if launch_args:
                raise SafetyPolicyError(
                    "Passing command-line args to Start Menu applications is forbidden.",
                    code="blocked_by_policy",
                    process_name=str(start_entry.get("displayName") or ""),
                )
            app_id = str(start_entry["appId"])
            disp_name = str(start_entry.get("displayName") or "")
            low_id = app_id.lower()
            disp_low = disp_name.strip().lower()
            id_basename = Path(app_id).name.lower()
            id_tokens = {t for t in re.split(r"[^a-z0-9]+", low_id) if t}
            disp_tokens = {t for t in re.split(r"[^a-z0-9]+", disp_low) if t}
            blocked_match = id_basename in blocked_procs
            if not blocked_match:
                for bad in blocked_procs:
                    stem = bad.removesuffix(".exe").strip().lower()
                    if not stem:
                        continue
                    if (
                        stem == disp_low
                        or stem in id_tokens
                        or stem in disp_tokens
                        or (len(stem) >= 5 and (stem in low_id or stem in disp_low))
                    ):
                        blocked_match = True
                        break
            if blocked_match:
                raise SafetyPolicyError(
                    f"Safety policy forbids launching blocked Start Menu app '{app_id}'.",
                    code="blocked_by_policy",
                    process_name=app_id.lower(),
                )
            os.startfile(f"shell:AppsFolder\\{app_id}")  # noqa: S606 - verified Start Menu AppID only

        wait_sec = min(float(args.get("wait_seconds", 2.5)), 8.0)
        deadline = time.time() + max(0.0, wait_sec)
        new_windows: List[Dict[str, Any]] = []
        while time.time() < deadline:
            time.sleep(0.06)
            cur = _win_mod._enumerate_windows()
            new_windows = [w for w in cur if w["id"] not in before_ids]
            if new_windows:
                break

        if background and prev_fg and win32_api.user32.IsWindow(wt.HWND(prev_fg)):
            if win32_api._get_foreground_hwnd() != prev_fg:
                capture._activate_hwnd(prev_fg)
                new_windows = [
                    _win_mod._describe_window(w["id"]) or w for w in new_windows
                ]

        return {
            "launched": app,
            "args": launch_args,
            "background": background,
            "new_windows": [security._copy_window_with_wrapped_title(w) for w in new_windows],
            "hint": "Call list_windows/list_apps if the app window took longer to appear.",
        }


def tool_activate_window(args: Dict[str, Any]) -> Dict[str, Any]:
    window_id = int(args["window_id"])
    with state._mutation_guard():
        _win_mod._require_target_window(window_id)
        capture._activate_hwnd(window_id)
        return security._copy_window_with_wrapped_title(_win_mod._require_target_window(window_id))


def tool_get_window_state(args: Dict[str, Any]) -> Tuple[Dict[str, Any], Optional[str], str]:
    delivery_mode = capture._normalize_delivery_mode(args.get("delivery_mode"))
    if delivery_mode != "background":
        with state._mutation_guard():
            return _get_window_state_impl(args, delivery_mode)
    return _get_window_state_impl(args, delivery_mode)


def _get_window_state_impl(
    args: Dict[str, Any], delivery_mode: str
) -> Tuple[Dict[str, Any], Optional[str], str]:
    t_total0 = time.perf_counter()
    window_id = int(args["window_id"])
    include_screenshot = bool(args.get("include_screenshot", True))
    include_text = bool(args.get("include_text", False))
    include_ocr = bool(args.get("include_ocr", False))
    image_format = str(args.get("image_format", "jpeg")).strip().lower()
    annotate = bool(args.get("annotate", False))
    capture_backend = capture._normalize_capture_backend(args.get("capture_backend"))
    ocr_lang = args.get("ocr_lang")
    if not include_screenshot and not include_text and not include_ocr:
        include_screenshot = True

    info = _win_mod._require_target_window(window_id)
    minimized_background = False
    if info.get("is_minimized"):
        if delivery_mode == "background":
            # Do NOT call ShowWindow(SW_SHOWNOACTIVATE) — keep minimized windows minimized and fall back to UIA tree only.
            minimized_background = True
            include_text = True
            include_screenshot = False
            include_ocr = False
        else:
            capture._activate_hwnd(window_id)
            info = _win_mod._require_target_window(window_id)

    obs = state._ensure_obs(window_id)
    result: Dict[str, Any] = {
        "window": security._copy_window_with_wrapped_title(info),
        "screenshot": None,
        "accessibility": None,
        "ocr": None,
        "capture_backend": "none_minimized" if minimized_background else None,
    }
    if minimized_background:
        result["minimized_background_notice"] = (
            "Window is minimized under delivery_mode='background'; skipped pixel capture and window restore, returning UIA accessibility tree only."
        )

    perf_ms: Dict[str, float] = {}
    b64_img: Optional[str] = None
    mime_type = "image/jpeg"
    proc_name = str(info.get("process_name") or "")

    uia_fut = None
    uia_t0 = time.perf_counter()
    if include_text:
        uia_fut = state._submit_with_ctx(
            capture._inspect_uia_with_breaker,
            window_id,
            proc_name,
            int(args.get("max_nodes", 250)),
            int(args.get("max_depth", 14)),
        )

    shot: Optional[state.ScreenshotRecord] = None
    raw_im: Optional[Image.Image] = None
    bounds: Optional[Tuple[int, int, int, int]] = None
    fp = ""
    backend_used = ""
    cap_stale = False
    shot_fut = None
    ocr_fut = None
    ocr_t0 = 0.0
    encode_t0 = 0.0

    if include_screenshot or include_ocr:
        cap_t0 = time.perf_counter()
        raw_im, bounds, backend_used, cap_stale = capture._capture_window_image_ex(
            window_id,
            allow_foreground_fallback=(delivery_mode != "background"),
            capture_backend=capture_backend,
        )
        perf_ms["capture"] = round((time.perf_counter() - cap_t0) * 1000.0, 1)
        result["capture_backend"] = backend_used
        obs.capture_backend = backend_used
        ox, oy, pw, ph = bounds
        fp = capture._image_fingerprint(raw_im)
        obs.last_fingerprint = fp

        if include_ocr:
            ocr_t0 = time.perf_counter()
            ocr_fut = state._submit_with_ctx(capture._run_ocr_on_image, window_id, raw_im, ox, oy, 1.0, None, 2900, ocr_lang)

        if include_screenshot and not annotate:
            encode_t0 = time.perf_counter()
            shot_fut = state._submit_with_ctx(
                capture._save_screenshot,
                window_id,
                raw_im,
                bounds,
                image_format,
                82,
                False,
                None,
                None,
                fp,
            )

    if ocr_fut is not None:
        ocr_res = ocr_fut.result()
        perf_ms["ocr"] = round((time.perf_counter() - ocr_t0) * 1000.0, 1)
        if ocr_res.get("ok"):
            obs.ocr_lines = ocr_res.get("lines", [])
            obs.ocr_origin = (bounds[0], bounds[1]) if bounds else (0, 0)
            obs.ocr_size = (bounds[2], bounds[3]) if bounds else (0, 0)
        pw_val = bounds[2] if bounds else 1
        ph_val = bounds[3] if bounds else 1
        if shot_fut is not None and not annotate:
            shot, b64_img, mime_type = shot_fut.result()
            perf_ms["encode"] = round((time.perf_counter() - encode_t0) * 1000.0, 1)
            obs.screenshot = shot
            shot_fut = None
        result["ocr"] = capture._format_ocr_block(ocr_res, pw_val, ph_val, shot)

    if uia_fut is not None:
        uia_res = uia_fut.result()
        uia_elapsed = round((time.perf_counter() - uia_t0) * 1000.0, 1)
        perf_ms["uia"] = uia_elapsed
        if uia_res.get("ok"):
            capture._store_uia_observation(obs, uia_res)
            capture._maybe_mark_slow_uia(obs, uia_res, float(uia_res.get("elapsed_ms", uia_elapsed)))
            raw_tree = uia_res.get("tree", "")
            raw_foc = uia_res.get("focused_element")
            raw_sel_text = uia_res.get("selected_text")
            raw_doc_text = uia_res.get("document_text")
            result["accessibility"] = {
                "tree": security._wrap_untrusted_ui_text(raw_tree) if raw_tree else "",
                "focused_element": security._wrap_untrusted_ui_text(raw_foc) if raw_foc else None,
                "selected_elements": [
                    security._wrap_untrusted_ui_text(str(s)) for s in (uia_res.get("selected_elements") or [])
                ],
                "selected_text": security._wrap_untrusted_ui_text(raw_sel_text) if raw_sel_text else None,
                "document_text": security._wrap_untrusted_ui_text(raw_doc_text) if raw_doc_text else None,
                "truncated": uia_res.get("truncated", False),
                "element_count": len(obs.elements),
                "mode": uia_res.get("mode", "uncached"),
            }
        else:
            acc_err: Dict[str, Any] = {"error": uia_res.get("error", "UIA inspection failed")}
            if uia_res.get("code"):
                acc_err["code"] = uia_res["code"]
            if uia_res.get("circuit_open") and not minimized_background:
                acc_err["degraded_to_ocr"] = True
                if result["ocr"] is None:
                    if raw_im is None or bounds is None:
                        cap_t0 = time.perf_counter()
                        raw_im, bounds, backend_used, cap_stale = capture._capture_window_image_ex(
                            window_id,
                            allow_foreground_fallback=(delivery_mode != "background"),
                            capture_backend=capture_backend,
                        )
                        perf_ms["capture"] = round((time.perf_counter() - cap_t0) * 1000.0, 1)
                        result["capture_backend"] = backend_used
                        obs.capture_backend = backend_used
                        fp = capture._image_fingerprint(raw_im)
                        obs.last_fingerprint = fp
                    deg_ocr_t0 = time.perf_counter()
                    deg_ocr = capture._run_ocr_on_image(
                        window_id, raw_im, bounds[0], bounds[1], scale=1.0, ocr_lang=ocr_lang
                    )
                    perf_ms["ocr"] = round((time.perf_counter() - deg_ocr_t0) * 1000.0, 1)
                    if deg_ocr.get("ok"):
                        obs.ocr_lines = deg_ocr.get("lines", [])
                        obs.ocr_origin = (bounds[0], bounds[1])
                        obs.ocr_size = (bounds[2], bounds[3])
                    result["ocr"] = capture._format_ocr_block(deg_ocr, bounds[2], bounds[3], shot)
            result["accessibility"] = acc_err

    if shot_fut is not None:
        shot, b64_img, mime_type = shot_fut.result()
        perf_ms["encode"] = round((time.perf_counter() - encode_t0) * 1000.0, 1)
        obs.screenshot = shot
    elif include_screenshot and shot is None and raw_im is not None and bounds is not None:
        encode_t0 = time.perf_counter()
        shot, b64_img, mime_type = capture._save_screenshot(
            window_id,
            raw_im,
            bounds,
            image_format=image_format,
            annotate=annotate,
            elements=obs.elements if include_text else None,
            ocr_lines=obs.ocr_lines if include_ocr else None,
            fingerprint=fp,
        )
        perf_ms["encode"] = round((time.perf_counter() - encode_t0) * 1000.0, 1)
        obs.screenshot = shot
        if result["ocr"] is not None and (include_ocr or (result.get("accessibility") or {}).get("degraded_to_ocr")):
            result["ocr"] = capture._format_ocr_block(
                {
                    "ok": True,
                    "lines": obs.ocr_lines,
                    "language": result["ocr"].get("language", ""),
                    "elapsed_ms": result["ocr"].get("elapsed_ms", 0),
                    "requested_language": result["ocr"].get("requested_language"),
                    "requested_lang_fallback": result["ocr"].get("requested_lang_fallback"),
                },
                bounds[2],
                bounds[3],
                shot,
            )

    if shot is not None:
        shot_dict: Dict[str, Any] = {
            "id": shot.screenshot_id,
            "path": shot.path,
            "image_width": shot.image_width,
            "image_height": shot.image_height,
            "pixel_width": shot.pixel_width,
            "pixel_height": shot.pixel_height,
            "origin_x": shot.origin_x,
            "origin_y": shot.origin_y,
            "coordinate_space": "image_pixels",
            "mime_type": shot.mime_type,
            "annotated": annotate,
            "fingerprint": shot.fingerprint,
            "capture_backend": backend_used,
        }
        if cap_stale:
            shot_dict["stale"] = True
            shot_dict["frame_cached"] = True
        result["screenshot"] = shot_dict

    perf_ms["total"] = round((time.perf_counter() - t_total0) * 1000.0, 1)
    result["perf_ms"] = perf_ms
    return result, b64_img, mime_type


def _maybe_return_state(
    window_id: int, args: Dict[str, Any], action_result: Dict[str, Any], default_wait_ms: int = 50
) -> Any:
    inc_shot = bool(args.get("include_screenshot", False))
    inc_text = bool(args.get("include_text", False))
    inc_ocr = bool(args.get("include_ocr", False))
    if not inc_shot and not inc_text and not inc_ocr:
        return action_result
    wait_ms = max(0, min(int(args.get("after_wait_ms", default_wait_ms)), 3000))
    if wait_ms > 0:
        time.sleep(wait_ms / 1000.0)
    state_payload, b64_img, mime_type = tool_get_window_state({
        "window_id": window_id,
        "include_screenshot": inc_shot,
        "include_text": inc_text,
        "include_ocr": inc_ocr,
        "image_format": args.get("image_format", "jpeg"),
        "annotate": args.get("annotate", False),
        "delivery_mode": args.get("delivery_mode", "background"),
        "capture_backend": args.get("capture_backend", "auto"),
        "ocr_lang": args.get("ocr_lang"),
        "max_nodes": args.get("max_nodes", 250),
        "max_depth": args.get("max_depth", 14),
    })
    state_payload["action_result"] = action_result
    return state_payload, b64_img, mime_type


def tool_doctor(args: Dict[str, Any]) -> Dict[str, Any]:
    """Run non-destructive health and capability diagnostics across desktop, policy, and helpers."""
    desktop = _win_mod._current_desktop_name()
    policy = security._get_security_policy()

    uia_ping = ipc.UIA.call({"op": "ping"})
    ocr_ping = ipc.OCR.call({"op": "ping"})
    ocr_langs = ipc.OCR.call({"op": "list_languages"})
    cap_ping = ipc.CAPTURE.call({"op": "ping"})

    with state._UIA_CB_LOCK:
        cb_snapshot = {k: dict(v) for k, v in state.UIA_CIRCUIT_BREAKER.items()}

    overall_ok = bool(
        uia_ping.get("ok")
        and ocr_ping.get("ok")
        and cap_ping.get("supported", cap_ping.get("ok"))
        and policy.get("valid", True)
    )
    return {
        "ok": overall_ok,
        "server_version": state.SERVER_VERSION,
        "desktop": desktop,
        "desktop_is_default": (desktop or "").lower() == "default",
        "elevated": _win_mod._CURRENT_PROCESS_ELEVATED,
        "python": sys.version.split()[0],
        "dependencies": {
            "Pillow": getattr(Image, "__version__", "installed"),
            "pywin32": "installed",
            "psutil": getattr(psutil, "__version__", "installed"),
        },
        "policy": {
            "path": policy["policy_path"],
            "file_loaded": policy["policy_file_loaded"],
            "valid": policy.get("valid", True),
            "parse_error": policy.get("parse_error", ""),
            "warnings": policy.get("warnings", []),
            "blocked_process_count": len(policy["blocked_process_names"]),
            "blocked_title_substring_count": len(policy["blocked_title_substrings"]),
            "high_risk_keyword_count": len(policy["high_risk_keywords"]),
            "require_confirmation_for_high_risk": policy["require_confirmation_for_high_risk"],
        },
        "helpers": {
            "uia": uia_ping,
            "ocr": ocr_ping,
            "ocr_languages": ocr_langs,
            "capture": cap_ping,
        },
        "uia_circuit_breaker": cb_snapshot,
    }
