#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""退出 ChatGPT 账号的所有登录设备（协议登录 + /backend-api/accounts/logout_all）。

依赖同目录的 gpt2fa 协议模块（vendored 自 gpt-2fa-porter / CodexPanel，MIT License）。
只使用标准库 + curl_cffi，无需 Node。

用法:
  python logout_all.py --email a@b.com --password pw --totp SECRET \
      --proxy socks5h://127.0.0.1:7897 --result out.json

输出:
  日志打印到 stdout；最终结果写入 --result 指定的 JSON 文件。
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXTRAS = HERE.parent
if str(EXTRAS) not in sys.path:
    sys.path.insert(0, str(EXTRAS))

from gpt2fa.chatgpt_ops import BackendClient, OpsError, logout_all_devices
from gpt2fa.protocol_login import ProtocolError, ProtocolSession, login_with_password


def log(msg: str) -> None:
    print(f"[logout] {msg}", flush=True)


def _device_brief(d: dict) -> dict:
    """只保留用于界面展示的少量设备字段，避免回传敏感信息。"""
    out = {}
    for key in (
        "id", "device_name", "name", "title", "device_type", "type", "platform",
        "os", "browser", "app_name", "client_name", "last_used_at", "last_active_at",
        "last_seen_at", "created_at", "is_current", "current",
    ):
        val = d.get(key)
        if isinstance(val, (str, int, float, bool)) and str(val).strip():
            out[key] = str(val)[:80]
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="退出 ChatGPT 账号所有登录设备")
    ap.add_argument("--email", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--totp", required=True)
    ap.add_argument("--proxy", default="")
    ap.add_argument("--timeout", type=float, default=40.0)
    ap.add_argument("--result", default="")
    ap.add_argument("--dry-run", action="store_true", help="只登录并读取活跃会话，不执行登出")
    args = ap.parse_args()

    started = time.time()
    result = {
        "ok": False,
        "email": args.email,
        "dry_run": bool(args.dry_run),
        "stage": "开始",
        "device_count": 0,
        "devices": [],
        "error": "",
        "error_code": "",
        "elapsed": 0,
    }

    def write_result() -> None:
        result["elapsed"] = round(time.time() - started, 2)
        if args.result:
            try:
                Path(args.result).write_text(
                    json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
                )
            except Exception as exc:  # pragma: no cover
                log(f"写入结果文件失败: {exc}")

    def on_stage(name: str) -> None:
        result["stage"] = str(name)
        log(f"阶段: {name}")

    try:
        ps = ProtocolSession(
            proxy=args.proxy,
            timeout=args.timeout,
            log=log,
        )
        login_res = login_with_password(
            email=args.email,
            password=args.password,
            totp_secret=args.totp,
            proxy=args.proxy,
            timeout=args.timeout,
            stage_cb=on_stage,
            log=log,
            session=ps,
        )
        access_token = str((login_res.session or {}).get("accessToken") or "").strip()
        if not access_token:
            raise ProtocolError("登录成功但未拿到 accessToken", code="access_token_missing")

        client = BackendClient(ps, access_token, log=log)

        # 登出前先读取活跃会话（只用于统计数量/展示，读取失败不阻断登出）
        devices: list[dict] = []
        try:
            data = client.sessions()
            raw_devices = data.get("devices") if isinstance(data, dict) else None
            if isinstance(raw_devices, list):
                devices = [x for x in raw_devices if isinstance(x, dict)]
            log(f"登出前活跃设备数: {len(devices)}")
        except OpsError as exc:
            log(f"读取活跃会话失败（继续执行登出）: {exc.code}")

        result["device_count"] = len(devices)
        result["devices"] = [_device_brief(d) for d in devices]

        if args.dry_run:
            result["ok"] = True
            result["stage"] = "dry-run"
            result["error"] = ""
            log(f"[dry-run] 不执行登出，活跃设备 {len(devices)} 台")
            write_result()
            return 0

        result["stage"] = "退出所有登录"
        client.logout_all()
        result["ok"] = True
        result["stage"] = "已退出所有登录"
        log("已提交全设备登出：成功")
        write_result()
        return 0
    except (ProtocolError, OpsError) as exc:
        result["error"] = str(exc)
        result["error_code"] = str(getattr(exc, "code", "") or type(exc).__name__)
        log(f"失败[{result['error_code']}]: {exc}")
        write_result()
        return 0
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["error_code"] = type(exc).__name__
        log(f"异常: {result['error']}")
        traceback.print_exc()
        write_result()
        return 0


if __name__ == "__main__":
    sys.exit(main())
