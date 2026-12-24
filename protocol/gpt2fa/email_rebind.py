# -*- coding: utf-8 -*-
"""ChatGPT 登录邮箱换绑协议实现（邮箱换绑 + 新邮箱验证码读取）。

流程：
  1. 用「旧邮箱 + 密码 + 2FA」协议登录（复用 protocol_login，可带代理/地区指纹）；
  2. GET  /backend-api/accounts/change_email/eligibility 检查是否可换绑；
  3. POST /backend-api/accounts/change_email/begin     向新邮箱发送验证码；
  4. 取验证码：从新邮箱 API（mail.leadbee.cn）自动轮询，或由调用方手动提供；
  5. POST /backend-api/accounts/change_email/verify    校验并完成换绑。

换绑后 ChatGPT 登录密码、2FA 密钥保持不变，仅登录邮箱变更。
"""
from __future__ import annotations

import html as _html
import json
import re
import time
import urllib.error
import urllib.request
from html import unescape
from typing import Any, Callable

CHATGPT_BASE = "https://chatgpt.com"
CHANGE_EMAIL_ELIGIBILITY = "/backend-api/accounts/change_email/eligibility"
CHANGE_EMAIL_BEGIN = "/backend-api/accounts/change_email/begin"
CHANGE_EMAIL_VERIFY = "/backend-api/accounts/change_email/verify"

MAIL_API_BASE = "https://mail.leadbee.cn/api"
MAIL_HEADERS = {
    "Content-Type": "application/json",
    "Origin": "https://mail.leadbee.cn",
    "Referer": "https://mail.leadbee.cn/",
}

OAI_CLIENT_VERSION = "prod-46437587156517d920436051cb9ab60a95f0503a"
OAI_CLIENT_BUILD = "9723596"

# 验证码邮件识别规则（与运维台 mail_bridge 保持一致）
CODE_HINT_RE = re.compile(
    r"验证码|校验码|验证代码|动态码|安全码|认证码|确认码|登录码|登录代码|临时代码|访问代码|"
    r"一次性(?:密码|代码)|verification\s*(?:code|number)|security\s*(?:code|number)|"
    r"authentication\s*code|confirmation\s*code|(?:sign[ -]?in|login)\s*code|"
    r"one[ -]?time\s*(?:code|password|passcode)|\botp\b|\bpasscode\b|\bpin\s*code\b|"
    r"認証コード|确认代码|确认码",
    re.I,
)
NEGATIVE_RE = re.compile(
    r"(?:changed|updated|removed|disabled|expired|compromised|更改|修改|变更|移除|停用|过期|失效|泄露)",
    re.I,
)


class EmailRebindError(RuntimeError):
    """邮箱换绑过程中的可读错误（带错误码便于上层分类/提示）。"""

    def __init__(self, message: str, *, code: str = "email_rebind_failed"):
        super().__init__(message)
        self.code = str(code or "email_rebind_failed")


# ────────────────────────────── 邮箱验证码提取 ──────────────────────────────

def strip_html(html_text: str) -> str:
    if not html_text:
        return ""
    t = str(html_text)
    t = re.sub(r"<style[\s\S]*?</style>", " ", t, flags=re.I)
    t = re.sub(r"<script[\s\S]*?</script>", " ", t, flags=re.I)
    t = re.sub(r"<br\s*/?>", "\n", t, flags=re.I)
    t = re.sub(r"</(?:p|div|li|tr|h[1-6])>", "\n", t, flags=re.I)
    t = re.sub(r"<[^>]+>", " ", t)
    t = _html.unescape(t)
    t = re.sub(r"[ \t]+\n", "\n", t)
    t = re.sub(r"\n{3,}", "\n\n", t)
    return t.strip()


def extract_codes(subject: str, text: str, html_text: str) -> list[str]:
    """从一封邮件的主题/正文中按提示词邻近度提取可能的验证码，按可信度排序。"""
    content = f"{subject or ''}\n{text or ''}\n{strip_html(html_text or '')}"
    content = content.replace("\ufeff", "").replace("\u00a0", " ").replace("\r\n", "\n")
    content = re.sub(r"[０-９]", lambda c: str(ord(c.group(0)) - 0xFF10), content)
    content = content[:200000]
    if not CODE_HINT_RE.search(content):
        return []

    def norm(s: str) -> str:
        return re.sub(r"[ \t\u00a0\u2010-\u2015-]+", "", s).upper()

    hint_spans = [(m.start(), m.end()) for m in CODE_HINT_RE.finditer(content)]
    pat = re.compile(
        r"(^|[^A-Z0-9])(\d{3}[ \t\u00a0\u2010-\u2015-]+\d{3}|"
        r"\d{2}(?:[ \t\u00a0\u2010-\u2015-]+\d{2}){2}|[A-Z0-9]{4,10})(?=$|[^A-Z0-9])",
        re.I | re.M,
    )
    best: dict[str, tuple[float, int]] = {}
    for m in pat.finditer(content):
        val = norm(m.group(2))
        if not re.search(r"\d", val):
            continue
        if re.fullmatch(r"\d+", val):
            if len(val) < 4 or len(val) > 8:
                continue
            if re.match(r"^(?:19|20)\d{2}$", val) or re.match(r"^(?:19|20)\d{6}$", val):
                continue
            if len(val) == 5:
                before = content[max(0, m.start() - 6): m.start()]
                if re.search(r"\b[A-Z]{2}\s*$", before):
                    continue
                if not any(abs(m.start() - hs) <= 160 for hs in [h[0] for h in hint_spans]):
                    continue
        else:
            if not (4 <= len(val) <= 10 and re.fullmatch(r"[A-Z0-9]+", val)):
                continue
        after = content[m.end(): m.end() + 1]
        prev_char = content[m.start(): m.start() + len(m.group(1)) + 1]
        if after == "@" or "/" in prev_char or "_" in prev_char:
            continue
        dist = min((abs(m.start() - hs) for hs in [h[0] for h in hint_spans]), default=10 ** 9)
        score = -dist * 0.01
        if not best.get(val) or score > best[val][0]:
            best[val] = (score, m.start())
    scored = sorted(best.items(), key=lambda kv: kv[1][0], reverse=True)
    return [v for v, _ in scored]


def _valid_6_digit(code: str) -> bool:
    return bool(re.fullmatch(r"\d{6}", code or ""))


def mail_code_from_messages(
    messages: list[dict[str, Any]],
    *,
    since_ts: float = 0.0,
    exclude_codes: set[str] | list[str] | None = None,
) -> str:
    """从邮件列表中寻找验证码；优先 6 位数字，忽略发码时间之前（留 120s 容差）的旧邮件。"""
    from datetime import datetime, timezone

    excluded = {str(c or "").strip().upper() for c in (exclude_codes or []) if str(c or "").strip()}
    items = sorted(messages or [], key=lambda m: str(m.get("date") or ""), reverse=True)
    for m in items:
        d = str(m.get("date") or "")
        if since_ts and d:
            try:
                dt = datetime.fromisoformat(d.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                if dt.timestamp() < since_ts - 120:
                    continue
            except Exception:
                pass
        codes = [
            c
            for c in extract_codes(str(m.get("subject") or ""), str(m.get("text") or ""), str(m.get("html") or ""))
            if str(c or "").strip().upper() not in excluded
        ]
        for c in codes:
            if _valid_6_digit(c):
                return c
        if codes:
            return codes[0]
    return ""


def _normalize_mail_api(mail_server: str = "") -> tuple[str, dict[str, str]]:
    raw = str(mail_server or "").strip().rstrip("/")
    if not raw or not raw.lower().startswith(("http://", "https://")):
        return MAIL_API_BASE, dict(MAIL_HEADERS)
    if raw.lower().endswith("/api"):
        origin = raw[:-4]
        api_base = raw
    else:
        origin = raw
        api_base = f"{raw}/api"
    headers = {
        "Content-Type": "application/json",
        "Origin": origin,
        "Referer": f"{origin}/",
    }
    return api_base, headers


def fetch_mail_messages(
    email: str,
    client_id: str,
    refresh_token: str,
    *,
    folder: str = "inbox",
    limit: int = 10,
    mail_server: str = "",
) -> tuple[list[dict[str, Any]] | None, str | None]:
    """调用接码服务拉取新邮箱邮件，返回 (messages, new_refresh_token)。失败时 messages 为 None。"""
    api_base, headers = _normalize_mail_api(mail_server)
    payload = {
        "email": str(email or "").strip().lower(),
        "clientId": str(client_id or "").strip(),
        "refreshToken": str(refresh_token or "").strip(),
        "folder": folder or "inbox",
        "limit": int(limit or 10),
    }
    body = json.dumps(payload).encode("utf-8")
    for ep in ("imap", "graph"):
        url = f"{api_base}/{ep}"
        req = urllib.request.Request(url, data=body, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=45) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            if data.get("success") and isinstance(data.get("messages"), list):
                return data["messages"], data.get("refreshToken")
            if ep == "graph":
                return None, None
        except urllib.error.HTTPError as exc:
            if ep == "imap" and exc.code in (413, 415, 429):
                continue
            if ep == "graph":
                return None, None
        except Exception:
            if ep == "graph":
                return None, None
    return None, None


def wait_for_mail_code(
    new_email: str,
    client_id: str,
    refresh_token: str,
    *,
    max_wait: float = 180.0,
    poll: float = 5.0,
    since_ts: float = 0.0,
    mail_server: str = "",
    exclude_codes: set[str] | list[str] | None = None,
    cancel_event: Any = None,
    log: Callable[[str], None] | None = None,
) -> tuple[str, str, str]:
    """轮询新邮箱等待验证码，返回 (code, refresh_token, error)。"""
    emit = log or (lambda _m: None)
    deadline = time.time() + max(1.0, float(max_wait or 180.0))
    token = str(refresh_token or "").strip()
    last_err = ""
    attempt = 0
    while time.time() < deadline:
        if cancel_event is not None and hasattr(cancel_event, "is_set") and cancel_event.is_set():
            return "", token, "已取消自动取码"
        attempt += 1
        try:
            messages, new_token = fetch_mail_messages(
                new_email, client_id, token, mail_server=mail_server
            )
        except Exception as exc:
            messages, new_token, err = None, None, str(exc)
            last_err = err
        else:
            err = ""
        if new_token and str(new_token).strip() != token:
            token = str(new_token).strip()
        if messages is None:
            last_err = last_err or "取件失败（凭证可能失效或接口异常）"
        else:
            code = mail_code_from_messages(messages, since_ts=since_ts, exclude_codes=exclude_codes)
            if code:
                emit(f"已从邮箱读取到验证码（第 {attempt} 次轮询）")
                return code, token, ""
            last_err = ""
        wait_sec = max(0.5, float(poll or 5.0))
        if cancel_event is not None and hasattr(cancel_event, "wait"):
            if cancel_event.wait(wait_sec):
                return "", token, "已取消自动取码"
        else:
            time.sleep(wait_sec)
    return "", token, (last_err or f"{int(max_wait)} 秒内未在最新邮件里找到验证码，请检查凭证或手动填写")


# ────────────────────────────── 协议接口封装 ──────────────────────────────

def _token_account_id(access_token: str) -> str:
    try:
        from .chatgpt_ops import token_auth_claims
        return str(token_auth_claims(access_token).get("chatgpt_account_id") or "").strip()
    except Exception:
        return ""


class EmailRebindSession:
    """一次已登录、已发送验证码的换绑会话（持有会话 Cookie 与 accessToken）。"""

    def __init__(self, ps: Any, access_token: str, account_id: str, old_email: str, new_email: str):
        self.ps = ps
        self.access_token = str(access_token or "").strip()
        self.account_id = str(account_id or "").strip()
        self.old_email = str(old_email or "").strip()
        self.new_email = str(new_email or "").strip().lower()
        self.device_id = str(getattr(ps, "device_id", "") or "")

    def _headers(self, path: str) -> dict[str, Any]:
        headers: dict[str, Any] = {}
        try:
            if hasattr(self.ps, "_common_headers"):
                headers.update(self.ps._common_headers() or {})
        except Exception:
            pass
        headers.update({
            "authorization": f"Bearer {self.access_token}",
            "accept": "*/*",
            "referer": f"{CHATGPT_BASE}/",
            "origin": CHATGPT_BASE,
            "oai-device-id": self.device_id,
            "oai-session-id": _uuid(),
            "oai-client-version": OAI_CLIENT_VERSION,
            "oai-client-build-number": OAI_CLIENT_BUILD,
            "oai-language": "zh-CN",
            "x-openai-target-path": path,
            "x-openai-target-route": path,
        })
        if path != CHANGE_EMAIL_ELIGIBILITY:
            headers["content-type"] = "application/json"
            if self.account_id:
                headers["chatgpt-account-id"] = self.account_id
        return headers

    def call(self, method: str, path: str, body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any], str]:
        url = f"{CHATGPT_BASE}{path}"
        kwargs: dict[str, Any] = {}
        if body is not None:
            kwargs["data"] = json.dumps(body, separators=(",", ":"))
        try:
            resp = self.ps.request(method, url, headers=self._headers(path), **kwargs)
        except Exception as exc:
            raise EmailRebindError(f"网络/代理请求失败: {exc}", code="proxy_error") from exc
        status = int(getattr(resp, "status_code", 0) or 0)
        text = str(getattr(resp, "text", "") or "")
        try:
            data = resp.json()
        except Exception:
            data = {"_raw": text[:400]}
        if not isinstance(data, dict):
            data = {"_raw": text[:400]}
        return status, data, text


def _uuid() -> str:
    import uuid
    return str(uuid.uuid4())


def begin_email_rebind(
    *,
    email: str,
    password: str,
    totp_secret: str,
    new_email: str,
    proxy: str = "",
    timeout: float = 40,
    locale: str = "",
    stage_cb: Callable[[str], None] | None = None,
    log: Callable[[str], None] | None = None,
    mail_creds: dict[str, Any] | None = None,
) -> EmailRebindSession:
    """登录旧账号并请求向新邮箱发送验证码，返回可用于 verify 的会话。"""
    from .protocol_login import ProtocolSession, login_with_password

    emit = log or (lambda _m: None)
    steps: list[str] = []

    def stage(name: str) -> None:
        steps.append(name)
        if stage_cb:
            stage_cb(name)
        emit(name)

    old_email = str(email or "").strip()
    new_email = str(new_email or "").strip().lower()
    if not old_email or "@" not in old_email:
        raise EmailRebindError("旧邮箱格式不正确", code="invalid_email")
    if not new_email or "@" not in new_email or "." not in new_email.split("@", 1)[-1]:
        raise EmailRebindError("新邮箱格式不正确", code="invalid_new_email")
    if new_email == old_email.lower():
        raise EmailRebindError("新邮箱不能与旧邮箱相同", code="same_email")

    ps = ProtocolSession(proxy=proxy, timeout=timeout, locale=locale, log=emit)
    try:
        stage("协议登录")
        res = login_with_password(
            email=old_email,
            password=password,
            totp_secret=totp_secret,
            proxy=proxy,
            timeout=timeout,
            locale=locale,
            stage_cb=stage_cb,
            log=emit,
            session=ps,
            mail_creds=mail_creds,
        )
        session = res.session if isinstance(getattr(res, "session", None), dict) else {}
        access_token = str(session.get("accessToken") or "").strip()
        if not access_token:
            raise EmailRebindError("登录完成但 session 未返回 accessToken", code="session_missing")
        account_id = _token_account_id(access_token)
        if not account_id:
            try:
                account_id = str(ps.session.cookies.get("_account") or "").strip()
            except Exception:
                account_id = ""
        rb = EmailRebindSession(ps, access_token, account_id, old_email, new_email)

        stage("检查换绑资格")
        status, elig, raw = rb.call("GET", CHANGE_EMAIL_ELIGIBILITY)
        emit(f"eligibility HTTP {status} {json.dumps(elig, ensure_ascii=False)[:120]}")
        if status >= 400:
            raise EmailRebindError(f"查询换绑资格失败 HTTP {status}: {raw[:200]}", code="ELIGIBILITY_FAILED")
        if elig.get("eligible") is not True:
            kind = str(elig.get("eligibility_type") or "unknown")
            raise EmailRebindError(f"该账号当前不能换绑邮箱 (type={kind})", code="NOT_ELIGIBLE")

        stage("向新邮箱发送验证码")
        status, bdata, raw = rb.call("POST", CHANGE_EMAIL_BEGIN, {"email": new_email})
        emit(f"begin HTTP {status} {json.dumps(bdata, ensure_ascii=False)[:120]}")
        if status >= 400:
            raise EmailRebindError(f"向新邮箱发送验证码失败 HTTP {status}: {raw[:300]}", code="BEGIN_FAILED")
        emit(f"验证码已发送到新邮箱 {new_email}")
        return rb
    except EmailRebindError:
        raise
    except Exception as exc:
        code = str(getattr(exc, "code", "") or type(exc).__name__)
        raise EmailRebindError(str(exc), code=code) from exc


def resend_email_rebind_code(session: EmailRebindSession) -> dict[str, Any]:
    """用已登录会话重新向新邮箱发送验证码（无需密码 / TOTP）。"""
    status, bdata, raw = session.call("POST", CHANGE_EMAIL_BEGIN, {"email": session.new_email})
    if status >= 400:
        raise EmailRebindError(f"重发验证码失败 HTTP {status}: {raw[:300]}", code="BEGIN_FAILED")
    return {"ok": True, "new_email": session.new_email}


def _valid_code(code: str) -> bool:
    """验证码格式：4-12 位数字或字母（兼容上游改为字母数字混合码）。"""
    return bool(re.fullmatch(r"[0-9A-Za-z]{4,12}", code or ""))


def verify_email_rebind(session: EmailRebindSession, code: str) -> dict[str, Any]:
    """用新邮箱验证码完成换绑。"""
    clean = re.sub(r"\s+", "", str(code or ""))
    if not _valid_code(clean):
        raise EmailRebindError("验证码应为 4-12 位数字或字母", code="invalid_code")
    status, data, raw = session.call("POST", CHANGE_EMAIL_VERIFY, {"email": session.new_email, "code": clean})
    if status >= 400:
        raise EmailRebindError(f"验证码校验失败 HTTP {status}: {raw[:300]}", code="VERIFY_FAILED")
    return {"ok": True, "email": session.old_email, "new_email": session.new_email}
