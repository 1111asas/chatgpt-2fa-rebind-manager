'use strict';

/**
 * Node.js ↔ Python 纯协议引擎桥接层。
 * 复用 protocol/gpt2fa（MIT License, Copyright (c) 2026 maile456）。
 *
 * 特点：
 * - 所有敏感凭据通过 stdin JSON 传递给 protocol/worker.py，不出现在进程命令行中；
 * - 代理完全动态解析（代理池轮询 → 显式代理 → 环境变量 → Windows 系统代理 → 直连），不写死任何端口；
 * - 支持 AbortSignal / proc 注册，取消任务可立刻终止子进程。
 */

const fs = require('fs');
const path = require('path');
const { spawn, execFileSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const WORKER_SCRIPT = path.join(ROOT, 'protocol', 'worker.py');

function resolvePython(customPath = '') {
  const candidates = [];
  const custom = String(customPath || '').trim();
  if (custom) candidates.push(custom);
  if (process.env.PROTOCOL_PYTHON) candidates.push(process.env.PROTOCOL_PYTHON.trim());
  candidates.push(path.join(ROOT, '.venv', 'Scripts', 'python.exe'));
  candidates.push(path.join(ROOT, '.venv', 'bin', 'python'));
  candidates.push(path.join(ROOT, '..', 'chatgpt-account-console', '.venv', 'Scripts', 'python.exe'));

  for (const p of candidates) {
    if (!p) continue;
    try {
      if (fs.existsSync(p)) return p;
    } catch {}
  }
  return process.platform === 'win32' ? 'python' : 'python3';
}

function parseProxyPool(raw) {
  return String(raw || '')
    .split(/\r?\n/)
    .map((x) => x.trim())
    .filter((x) => x && !x.startsWith('#') && /^(?:https?|socks5h?|socks4):\/\//i.test(x));
}

function normalizeProxyString(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  if (/^(?:https?|socks5h?|socks4):\/\//i.test(s)) return s;
  // 处理 Windows 注册表里类似 "http=127.0.0.1:XXXX;https=127.0.0.1:XXXX" 的格式
  if (s.includes('=')) {
    const parts = s.split(';').map((x) => x.trim()).filter(Boolean);
    let pick = '';
    for (const part of parts) {
      const [k, v] = part.split('=').map((x) => x.trim());
      if (!v) continue;
      if (/^https$/i.test(k)) { pick = v; break; }
      if (/^http$/i.test(k) && !pick) pick = v;
      if (/^socks$/i.test(k) && !pick) return 'socks5://' + v;
    }
    if (pick) return /^https?:\/\//i.test(pick) ? pick : 'http://' + pick;
  }
  return 'http://' + s;
}

function detectWindowsSystemProxy() {
  if (process.platform !== 'win32') return '';
  try {
    const out = execFileSync('reg', [
      'query',
      'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings',
      '/v', 'ProxyEnable',
    ], { encoding: 'utf8', timeout: 3000, windowsHide: true });
    const enMatch = /ProxyEnable\s+REG_DWORD\s+0x([0-9a-f]+)/i.exec(out);
    if (!enMatch || parseInt(enMatch[1], 16) !== 1) return '';
    const srvOut = execFileSync('reg', [
      'query',
      'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings',
      '/v', 'ProxyServer',
    ], { encoding: 'utf8', timeout: 3000, windowsHide: true });
    const srvMatch = /ProxyServer\s+REG_SZ\s+(.+)/i.exec(srvOut);
    if (!srvMatch) return '';
    return normalizeProxyString(srvMatch[1].trim());
  } catch {
    return '';
  }
}

function detectAutoProxy() {
  const envProxy = process.env.HTTPS_PROXY || process.env.https_proxy ||
    process.env.HTTP_PROXY || process.env.http_proxy ||
    process.env.ALL_PROXY || process.env.all_proxy || '';
  if (envProxy && envProxy.trim()) return normalizeProxyString(envProxy.trim());
  return detectWindowsSystemProxy();
}

function resolveProxy(settings = {}, index = 0) {
  const pool = parseProxyPool(settings.protocolProxyPool);
  if (pool.length > 0) {
    const i = Math.abs(Number(index) || 0) % pool.length;
    return pool[i];
  }
  const mode = String(settings.protocolProxy || 'auto').trim();
  if (!mode || mode.toLowerCase() === 'auto') return detectAutoProxy();
  if (mode.toLowerCase() === 'direct') return '';
  return normalizeProxyString(mode);
}

function redactProxy(proxyUrl) {
  const s = String(proxyUrl || '').trim();
  if (!s) return '直连';
  try {
    const u = new URL(s);
    const auth = (u.username || u.password) ? '***@' : '';
    return `${u.protocol}//${auth}${u.host}`;
  } catch {
    return s;
  }
}

function runProtocolWorker(payload, opts = {}) {
  const {
    pythonPath = '',
    onLog = null,
    onPendingSecret = null,
    onSpawn = null,
    timeoutMs = 180000,
    signal = null,
  } = opts;

  const py = resolvePython(pythonPath);

  return new Promise((resolve) => {
    let settled = false;
    let finalResult = null;
    let stdoutBuf = '';
    let stderrBuf = '';
    let timer = null;

    const finish = (res) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (signal && onAbort) signal.removeEventListener('abort', onAbort);
      resolve(res);
    };

    let proc;
    try {
      proc = spawn(py, ['-X', 'utf8', '-u', WORKER_SCRIPT], {
        windowsHide: true,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
    } catch (e) {
      return finish({ ok: false, code: 'SPAWN_FAILED', message: `无法启动 Python 协议进程（${py}）：${e.message || e}` });
    }

    if (typeof onSpawn === 'function') onSpawn(proc);

    const onAbort = () => {
      try { proc.kill(); } catch {}
      finish({ ok: false, code: 'CANCELLED', message: '已取消纯协议任务' });
    };
    if (signal) {
      if (signal.aborted) return onAbort();
      signal.addEventListener('abort', onAbort, { once: true });
    }

    if (timeoutMs > 0) {
      timer = setTimeout(() => {
        try { proc.kill(); } catch {}
        finish({ ok: false, code: 'TIMEOUT', message: `纯协议任务超时（>${Math.round(timeoutMs / 1000)}s）` });
      }, timeoutMs);
    }

    const handleLine = (line) => {
      const s = String(line || '').trim();
      if (!s) return;
      if (s.startsWith('[log] ')) {
        if (typeof onLog === 'function') onLog(s.slice(6));
      } else if (s.startsWith('[pending] ')) {
        if (typeof onPendingSecret === 'function') onPendingSecret(s.slice(10).trim());
      } else if (s.startsWith('[result] ')) {
        try { finalResult = JSON.parse(s.slice(9)); } catch {}
      }
    };

    proc.stdout.setEncoding('utf8');
    proc.stdout.on('data', (chunk) => {
      stdoutBuf += chunk;
      let idx;
      while ((idx = stdoutBuf.indexOf('\n')) >= 0) {
        const line = stdoutBuf.slice(0, idx);
        stdoutBuf = stdoutBuf.slice(idx + 1);
        handleLine(line);
      }
    });

    proc.stderr.setEncoding('utf8');
    proc.stderr.on('data', (chunk) => {
      if (stderrBuf.length < 4000) stderrBuf += chunk;
    });

    proc.on('error', (err) => {
      finish({ ok: false, code: 'SPAWN_FAILED', message: `启动 Python 失败（${py}）：${err.message || err}` });
    });

    proc.on('close', (exitCode) => {
      if (stdoutBuf.trim()) handleLine(stdoutBuf);
      if (finalResult && typeof finalResult === 'object') return finish(finalResult);
      const errTail = stderrBuf.trim().slice(0, 300);
      finish({
        ok: false,
        code: 'WORKER_CRASHED',
        message: errTail ? `协议进程异常退出（code=${exitCode}）：${errTail}` : `协议进程未返回结果（code=${exitCode}）`,
      });
    });

    try {
      proc.stdin.end(JSON.stringify(payload || {}), 'utf8');
    } catch (e) {
      try { proc.kill(); } catch {}
      finish({ ok: false, code: 'STDIN_FAILED', message: `写入协议进程参数失败：${e.message || e}` });
    }
  });
}

async function checkProtocolEnv(settings = {}) {
  const pool = parseProxyPool(settings.protocolProxyPool);
  const effective = resolveProxy(settings, 0);
  const res = await runProtocolWorker(
    { cmd: 'check' },
    { pythonPath: settings.protocolPython || '', timeoutMs: 15000 }
  );
  return {
    ok: !!res.ok,
    python: res.python || resolvePython(settings.protocolPython || ''),
    curl_cffi: res.curl_cffi || '',
    impersonate: res.impersonate || '',
    proxyMode: String(settings.protocolProxy || 'auto'),
    effectiveProxy: redactProxy(effective),
    poolCount: pool.length,
    error: res.ok ? '' : (res.message || '纯协议环境检测失败（请安装 curl_cffi）'),
  };
}

function protocolRotate2fa({ email, password, totpSecret, proxy, timeoutSec = 40, logoutAll = true, mailCreds = null, pythonPath = '', onLog, onPendingSecret, onSpawn, signal }) {
  return runProtocolWorker(
    {
      cmd: 'rotate2fa',
      email,
      password,
      totp_secret: totpSecret,
      proxy: proxy || '',
      timeout: timeoutSec,
      logout_all: !!logoutAll,
      mail_creds: mailCreds || null,
    },
    { pythonPath, onLog, onPendingSecret, onSpawn, timeoutMs: Math.max(90000, timeoutSec * 4000), signal }
  );
}

function protocolRebindBegin({ oldEmail, password, totpSecret, newEmail, proxy, timeoutSec = 40, stateFile, mailCreds = null, pythonPath = '', onLog, onSpawn, signal }) {
  return runProtocolWorker(
    {
      cmd: 'rebind-begin',
      old_email: oldEmail,
      password,
      totp_secret: totpSecret,
      new_email: newEmail,
      proxy: proxy || '',
      timeout: timeoutSec,
      state_file: stateFile,
      mail_creds: mailCreds || null,
    },
    { pythonPath, onLog, onSpawn, timeoutMs: Math.max(90000, timeoutSec * 4000), signal }
  );
}

function protocolRebindResend({ stateFile, proxy, timeoutSec = 40, pythonPath = '', onLog, onSpawn, signal }) {
  return runProtocolWorker(
    {
      cmd: 'rebind-resend',
      state_file: stateFile,
      proxy: proxy || '',
      timeout: timeoutSec,
    },
    { pythonPath, onLog, onSpawn, timeoutMs: Math.max(60000, timeoutSec * 2500), signal }
  );
}

function protocolRebindVerify({ stateFile, code, proxy, timeoutSec = 40, alsoChange2fa = false, logoutAll = true, pythonPath = '', onLog, onPendingSecret, onSpawn, signal }) {
  return runProtocolWorker(
    {
      cmd: 'rebind-verify',
      state_file: stateFile,
      code,
      proxy: proxy || '',
      timeout: timeoutSec,
      also_change_2fa: !!alsoChange2fa,
      logout_all: !!logoutAll,
    },
    { pythonPath, onLog, onPendingSecret, onSpawn, timeoutMs: Math.max(90000, timeoutSec * 4000), signal }
  );
}

function protocolProbeAlive({ email, password = '', totpSecret = '', accessToken = '', sessionToken = '', refreshToken = '', allowLogin = false, mailCreds = null, proxy = '', timeoutSec = 40, pythonPath = '', onLog, onSpawn, signal }) {
  return runProtocolWorker(
    {
      cmd: 'probe-alive',
      email,
      password,
      totp_secret: totpSecret,
      access_token: accessToken,
      session_token: sessionToken,
      refresh_token: refreshToken,
      allow_login: !!allowLogin,
      mail_creds: mailCreds || null,
      proxy: proxy || '',
      timeout: timeoutSec,
    },
    { pythonPath, onLog, onSpawn, timeoutMs: allowLogin ? Math.max(90000, timeoutSec * 3500) : Math.max(30000, timeoutSec * 1500), signal }
  );
}

function protocolOAuthCodex({ email, password = '', totpSecret = '', refreshToken = '', refreshOnly = false, mailCreds = null, proxy = '', timeoutSec = 40, pythonPath = '', onLog, onSpawn, signal }) {
  return runProtocolWorker(
    {
      cmd: 'oauth-codex',
      email,
      password,
      totp_secret: totpSecret,
      refresh_token: refreshToken,
      refresh_only: !!refreshOnly,
      mail_creds: mailCreds || null,
      proxy: proxy || '',
      timeout: timeoutSec,
    },
    { pythonPath, onLog, onSpawn, timeoutMs: refreshOnly ? Math.max(30000, timeoutSec * 1500) : Math.max(90000, timeoutSec * 4000), signal }
  );
}

module.exports = {
  resolvePython,
  parseProxyPool,
  resolveProxy,
  redactProxy,
  checkProtocolEnv,
  protocolRotate2fa,
  protocolRebindBegin,
  protocolRebindResend,
  protocolRebindVerify,
  protocolProbeAlive,
  protocolOAuthCodex,
};
