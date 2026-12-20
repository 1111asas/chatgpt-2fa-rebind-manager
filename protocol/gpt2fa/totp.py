"""Base32 TOTP normalization and 6-digit code generation."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import struct
import time
from urllib.parse import parse_qs, urlparse


def normalize_totp_secret(raw: str) -> str:
    """Normalize a Base32 TOTP secret or otpauth:// URI into uppercase Base32."""
    text = str(raw or "").strip()
    if not text:
        raise ValueError("TOTP 密钥为空")
    if text.lower().startswith("otpauth://"):
        parsed = urlparse(text)
        secret_vals = parse_qs(parsed.query).get("secret") or []
        if not secret_vals or not secret_vals[0].strip():
            raise ValueError("otpauth URI 缺少 secret 参数")
        text = secret_vals[0].strip()
    cleaned = re.sub(r"[\s\-]+", "", text).upper()
    if len(cleaned) < 8:
        raise ValueError("TOTP 密钥长度过短")
    padded = cleaned + "=" * ((8 - len(cleaned) % 8) % 8)
    try:
        base64.b32decode(padded, casefold=True)
    except Exception as exc:
        raise ValueError("TOTP 密钥不是有效的 Base32 格式") from exc
    return cleaned


def current_totp(secret: str, *, for_time: float | None = None, period: int = 30, digits: int = 6) -> str:
    """Return the 6-digit RFC 6238 TOTP code (pure stdlib, no pyotp dependency)."""
    normalized = normalize_totp_secret(secret)
    padded = normalized + "=" * ((8 - len(normalized) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    stamp = time.time() if for_time is None else float(for_time)
    counter = int(stamp // period)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)
