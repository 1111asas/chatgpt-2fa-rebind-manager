'use strict';

/**
 * 本地控制台（只监听 127.0.0.1:8787）。
 * 网页界面：http://127.0.0.1:8787
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const url = require('url');

const { runPhase1, runCodexLink, runCodexStandalone, captureWebSession, captureCodexOAuth, runCodexOAuthOnPage, rotateTotpAndLogoutOnPage, beginEmailRebind, resendEmailRebind, verifyEmailRebind } = require('./lib/automation');
const mailOtp = require('./lib/mail-otp');
const protocolLib = require('./lib/protocol');
const totp = require('./lib/totp');
const { sleep } = require('./lib/util');
const store = require('./lib/store');
const sub2apiConv = require('./lib/sub2api');
const oauthLib = require('./lib/oauth');
const { parseAccountLines } = require('./lib/parse');
const updater = require('./lib/updater');

const PORT = Number(process.env.PORT || 8787);
const HOST = '127.0.0.1';
const PUBLIC = path.join(__dirname, 'public');

const STEP_NAMES = ['login', 'security', 'mfa', 'save', 'logoutother', 'codex'];

function emptyRebindState() {
  return {
    stage: 'idle', // idle | login | checking | sending | polling_mail | awaiting_code | verifying | rotating_2fa | done | error
    engine: 'chrome', // chrome | protocol
    oldEmail: '',
    newEmail: '',
    alsoChange2fa: false,
    autoMail: false,
    mailPollAttempt: 0,
    mailServer: mailOtp.DEFAULT_MAIL_SERVER,
    message: '',
    error: '',
    newSecret: '',
    startedAt: 0,
    completedAt: 0,
  };
}

function unlinkQuiet(filePath) {
  try { if (filePath && fs.existsSync(filePath)) fs.unlinkSync(filePath); } catch {}
}

function protoStatePath(id) {
  return path.join(store.DATA_DIR, `.proto-rebind-${String(id || 'x').replace(/[^a-zA-Z0-9_-]/g, '')}.json`);
}

function normEngine(v) {
  return String(v || '').trim().toLowerCase() === 'protocol' ? 'protocol' : 'chrome';
}

const ACTIVE_PROCS = new Set();
function trackProc(proc) {
  if (!proc) return;
  ACTIVE_PROCS.add(proc);
  proc.once('close', () => ACTIVE_PROCS.delete(proc));
  proc.once('error', () => ACTIVE_PROCS.delete(proc));
}
function killAllProcs() {
  for (const p of [...ACTIVE_PROCS]) {
    try { p.kill(); } catch {}
  }
  ACTIVE_PROCS.clear();
}

const S = {
  id: null,
  engine: 'chrome', // chrome | protocol
  phase: 'idle', // idle | phase1 | ready | codex | done | error | cancelled | queue | rebind_running | rebind_code | rebind_done
  steps: Object.fromEntries(STEP_NAMES.map((k) => [k, 'pending'])),
  logs: [],
  email: '',
  newSecret: '',
  otpauth: '',
  codexCallback: '',
  error: '',
  browser: null,
  context: null,
  page: null,
  startedAt: 0,
  ctl: null,
  codexAccount: '',
  // 队列（持久化在 data/queue.json）：
  // { running, stopRequested, engine, items:[{id,email,password,secret,status,step,error,newSecret,addedAt}] }
  queue: null,
  currentItem: null,
  codexBusy: false,
  codexRunId: 0,
  sub2ExportBusy: false,
  deadline: 0, // 单账号「待回传」倒计时截止时间（ms）
  rebind: emptyRebindState(),
  _rebindMailCreds: null, // 仅内存持有新邮箱 OAuth 凭证，不写入 /api/state
  _rebindSentAtSec: 0,
  _rebindProtoStateFile: '',
};

// 队列并发池：槽位上限来自设置 data/settings.json 的 queueSlots（默认 5）。
// 槽位状态：running（改2FA中）→ ready（待回传，倒计时保留浏览器）→ codex（正在回传）→ 关闭后抽新号。
// 倒计时结束（默认 30 分钟）→ 自动关闭该槽位浏览器并释放槽位。
const Q = { workers: [] };
// 批量换绑邮箱并发池（纯内存持有密码和接码 token，/api/state 仅返回脱敏摘要）
const REBIND_Q = {
  running: false,
  stopRequested: false,
  engine: 'chrome', // chrome | protocol
  concurrency: 2,
  alsoChange2fa: false,
  items: [],
  workers: [],
};
function rebindBatchBusy() {
  return !!(REBIND_Q.running || REBIND_Q.workers.length > 0);
}
function rebindBatchSummary() {
  const items = REBIND_Q.items;
  const cnt = { pending: 0, running: 0, done: 0, failed: 0 };
  for (const it of items) { if (cnt[it.status] !== undefined) cnt[it.status]++; else cnt.pending++; }
  return {
    running: !!REBIND_Q.running,
    stopRequested: !!REBIND_Q.stopRequested,
    engine: REBIND_Q.engine || 'chrome',
    concurrency: REBIND_Q.concurrency,
    alsoChange2fa: !!REBIND_Q.alsoChange2fa,
    active: REBIND_Q.workers.length,
    total: items.length,
    pending: cnt.pending,
    inProgress: cnt.running,
    done: cnt.done,
    failed: cnt.failed,
    workers: REBIND_Q.workers.map((w) => ({
      slot: w.slot, itemId: w.itemId, email: w.email, newEmail: w.newEmail,
      engine: w.engine || 'chrome',
      status: w.status, stage: w.stage || '',
      url: (() => { try { return w.page ? w.page.url() : ''; } catch { return ''; } })(),
    })),
    items: items.map((it) => ({
      id: it.id, email: it.email, newEmail: it.newEmail,
      status: it.status, stage: it.stage || '', error: it.error || '', warn: it.warn || '',
      changed2fa: !!it.changed2fa, engine: it.engine || '', slot: it.slot || '', addedAt: it.addedAt || '',
    })),
  };
}
function queueLimit() {
  return parseInt(store.loadSettings().queueSlots, 10) || 5;
}
function keepAliveMs() {
  return (parseInt(store.loadSettings().keepAliveMinutes, 10) || 30) * 60000;
}
function exportLimit() {
  return parseInt(store.loadSettings().exportSlots, 10) || 5;
}

// ---- 「待回传/待导出」保留倒计时：到点自动关闭浏览器并释放槽位 ----
function clearSingleDeadline() {
  if (S._deadlineTimer) { clearTimeout(S._deadlineTimer); S._deadlineTimer = null; }
  S.deadline = 0;
}
function armSingleDeadline() {
  clearSingleDeadline();
  S.deadline = Date.now() + keepAliveMs();
  S._deadlineTimer = setTimeout(async () => {
    if (!['ready', 'rebind_code', 'rebind_done'].includes(S.phase)) return;
    if (S.phase === 'rebind_code') {
      pushLog('换绑验证码等待超时：自动清理会话（' + (S.rebind.oldEmail || S.email) + ' → ' + S.rebind.newEmail + '）');
      S.rebind.stage = 'error';
      S.rebind.error = '等待验证码超时，会话已自动清理，请重新开始换绑';
      unlinkQuiet(S._rebindProtoStateFile);
      S._rebindProtoStateFile = '';
    } else if (S.phase === 'rebind_done') {
      pushLog('保留倒计时结束：自动关闭浏览器（换绑已完成：' + (S.rebind.newEmail || S.email) + '）');
    } else {
      pushLog('保留倒计时结束：自动关闭浏览器（' + S.email + '；2FA 已改好，可稍后重新登录做回传/导出）');
    }
    S.phase = 'expired';
    S.deadline = 0;
    await cleanupBrowser();
  }, keepAliveMs());
}
function armWorkerDeadline(w) {
  if (w._timer) clearTimeout(w._timer);
  if (!w.deadline) return;
  const wait = Math.max(0, w.deadline - Date.now());
  w._timer = setTimeout(async () => {
    if (!Q.workers.includes(w)) return;
    if (w.status === 'running' || w.status === 'codex') { w.deadline = Date.now() + 5000; armWorkerDeadline(w); return; }
    pushLog('[槽位' + w.slot + '] 保留倒计时结束：自动关闭浏览器并释放槽位（' + w.email + '）');
    if (w.item) {
      if (w.item.status !== 'failed') { w.item.status = 'expired'; w.item.step = 'expired'; }
      w.item.deadline = 0; w.item.slot = 0;
    }
    await closeQueueWorker(w);
    persistQueue();
    fillQueueSlots();
    maybeFinishQueue();
  }, wait);
}

// 内嵌浏览器画面：按槽位缓存截图（JPEG），同一时间只允许一张截图在跑。
const frameCache = new Map();

function queueObj() {
  if (!S.queue) {
    const q = store.loadQueue();
    q.items = (q.items || []).map((x) => {
      if (x.status === 'running') { x.status = 'pending'; x.step = ''; x.slot = 0; }
      else if (x.status === 'codex' || x.status === 'done') x.status = 'waiting';
      // 进程重启后，浏览器都没了：等待回传的槽位已不存在 → 标记为「已过期（未回传）」，可重新加入
      if (x.status === 'waiting' || x.status === 'exporting') { x.status = 'expired'; x.step = 'expired'; x.slot = 0; x.deadline = 0; }
      x.slot = 0; x.deadline = 0;
      return x;
    });
    q.running = false;
    q.stopRequested = false;
    S.queue = q;
  }
  return S.queue;
}

function persistQueue() {
  try { store.saveQueue({ items: S.queue.items }); } catch {}
}

function pushLog(msg) {
  const line = { t: new Date().toISOString(), msg: String(msg) };
  S.logs.push(line);
  if (S.logs.length > 600) S.logs.splice(0, S.logs.length - 600);
  console.log('[log]', line.msg);
}

function makeCtl() {
  return {
    attempts: new Map(),
    codeProvider: null,
    browser: null,
    log: (m) => pushLog(m),
    step: (name, v) => {
      if (S.steps[name] !== undefined) S.steps[name] = v;
      if (v === 'active' && S.currentItem) { S.currentItem.step = name; persistQueue(); }
      pushLog('STEP ' + name + ' -> ' + v);
    },
  };
}

function makeWorkerCtl(w) {
  return {
    attempts: new Map(),
    codeProvider: null,
    browser: null,
    log: (m) => pushLog('[槽位' + w.slot + '] ' + m),
    step: (name, v) => {
      if (v === 'active') { w.item.step = name; persistQueue(); }
      pushLog('[槽位' + w.slot + '] STEP ' + name + ' -> ' + v);
    },
  };
}

function workerBySlot(slot) {
  return Q.workers.find((w) => w.slot === Number(slot)) || null;
}
function workerByEmail(email) {
  const key = String(email || '').toLowerCase();
  return Q.workers.find((w) => String(w.email || '').toLowerCase() === key) || null;
}

function queueSummary() {
  const q = queueObj();
  const items = q.items || [];
  const cnt = { pending: 0, running: 0, waiting: 0, codex: 0, consumed: 0, failed: 0, expired: 0, returned: 0, done: 0 };
  for (const it of items) { if (cnt[it.status] !== undefined) cnt[it.status]++; else cnt.pending++; }
  const qEngine = q.engine || 'chrome';
  return {
    running: !!q.running, stopRequested: !!q.stopRequested,
    engine: qEngine,
    limit: qEngine === 'protocol' ? (parseInt(store.loadSettings().protocolSlots, 10) || 5) : queueLimit(),
    active: Q.workers.length,
    total: items.length,
    pending: cnt.pending, inProgress: cnt.running, waiting: cnt.waiting,
    codex: cnt.codex, consumed: cnt.consumed, failed: cnt.failed, expired: cnt.expired, returned: cnt.returned, done: cnt.done,
    workers: Q.workers.map((w) => ({ slot: w.slot, email: w.email, engine: w.engine || 'chrome', status: w.status, error: w.error || '', itemId: w.itemId,
      deadline: w.deadline || 0, remainingMs: w.deadline ? Math.max(0, w.deadline - Date.now()) : 0,
      url: (() => { try { return w.page ? w.page.url() : ''; } catch { return ''; } })() })),
    items: items.map((it) => ({
      id: it.id, email: it.email, status: it.status, step: it.step || '', error: it.error || '',
      newSecret: it.newSecret || '', addedAt: it.addedAt || '', slot: it.slot || 0,
      deadline: it.deadline || 0, remainingMs: it.deadline ? Math.max(0, it.deadline - Date.now()) : 0,
      via: it.via || '',
    })),
  };
}

// 账号测活并发池（仅内存状态，不透传任何 token）
const ALIVE = {
  running: false,
  cancel: false,
  allowLogin: false,
  concurrency: 5,
  total: 0,
  done: 0,
  active: 0,
  startedAt: 0,
  finishedAt: 0,
  stats: { alive: 0, banned: 0, token_expired: 0, no_token: 0, bad_password: 0, bad_2fa: 0, need_verify: 0, error: 0 },
  results: [],
};
function aliveSnapshot() {
  return {
    running: !!ALIVE.running,
    allowLogin: !!ALIVE.allowLogin,
    concurrency: ALIVE.concurrency,
    total: ALIVE.total,
    done: ALIVE.done,
    active: ALIVE.active,
    startedAt: ALIVE.startedAt,
    finishedAt: ALIVE.finishedAt,
    stats: { ...ALIVE.stats },
    results: ALIVE.results.slice(-60),
  };
}

function snapshot() {
  const qs = store.quotaState();
  return {
    id: S.id, engine: S.engine || 'chrome', phase: S.phase, steps: S.steps, logs: S.logs.slice(-200),
    email: S.email, newSecret: S.newSecret, otpauth: S.otpauth,
    codexCallback: S.codexCallback, error: S.error, startedAt: S.startedAt,
    codexBusy: !!S.codexBusy,
    sub2ExportBusy: !!S.sub2ExportBusy,
    browserOpen: browserIsOpen(),
    url: (() => { try { const p = S.page || (S.ctl && S.ctl.page); return p ? p.url() : ''; } catch { return ''; } })(),
    queue: queueSummary(),
    codexAccount: S.codexAccount,
    deadline: S.deadline || 0,
    remainingMs: S.deadline ? Math.max(0, S.deadline - Date.now()) : 0,
    limits: limitsSnapshot(),
    export: exportSnapshot(),
    aliveCheck: aliveSnapshot(),
    rebind: { ...S.rebind, history: store.loadRebindHistory().slice(0, 200) },
    rebindBatch: rebindBatchSummary(),
    // 兼容旧字段（已不再作为门槛）：仅表示「已改 2FA / 曾经回传或导出」
    quota: {
      availableCount: qs.available.length,
      usedCount: qs.used.length,
      available: qs.available.map((a) => ({ email: a.email, twofaChangedAt: a.twofaChangedAt })),
      used: qs.used.map((a) => ({ email: a.email, quotaUsedAt: a.quotaUsedAt })),
    },
  };
}

function limitsSnapshot() {
  const st = store.loadSettings();
  return {
    queueSlots: st.queueSlots,
    exportSlots: st.exportSlots,
    keepAliveMinutes: st.keepAliveMinutes,
    protocolSlots: st.protocolSlots,
    protocolTimeoutSec: st.protocolTimeoutSec,
  };
}

function json(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => (data += c));
    req.on('end', () => { try { resolve(data ? JSON.parse(data) : {}); } catch { resolve({}); } });
  });
}

function serveStatic(res, file) {
  const full = path.join(PUBLIC, file);
  if (!full.startsWith(PUBLIC) || !fs.existsSync(full)) { res.writeHead(404); res.end('not found'); return; }
  const ext = path.extname(full).toLowerCase();
  const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };
  res.writeHead(200, { 'Content-Type': types[ext] || 'application/octet-stream', 'Cache-Control': 'no-store' });
  fs.createReadStream(full).pipe(res);
}

async function closeBrowserFast(b, ms = 2000) {
  if (!b || typeof b.close !== 'function') return;
  try {
    await Promise.race([b.close().catch(() => {}), sleep(ms)]);
  } catch {}
}

async function cleanupBrowser() {
  const b1 = S.browser;
  const b2 = S.ctl && S.ctl.browser;
  if (S.ctl) S.ctl.cancelled = true;
  S.browser = null; S.context = null; S.page = null; S.ctl = null;
  frameCache.clear();
  const tasks = [];
  if (b1) tasks.push(closeBrowserFast(b1, 2000));
  if (b2 && b2 !== b1) tasks.push(closeBrowserFast(b2, 2000));
  if (tasks.length) await Promise.all(tasks);
}

function browserAlive(b) {
  try { return !!(b && typeof b.isConnected === 'function' ? b.isConnected() : b); } catch { return false; }
}

function browserIsOpen() {
  return browserAlive(S.browser) || browserAlive(S.ctl && S.ctl.browser) ||
    Q.workers.some((w) => browserAlive(w.browser) || browserAlive(w.ctl && w.ctl.browser)) ||
    REBIND_Q.workers.some((w) => browserAlive(w.browser) || browserAlive(w.ctl && w.ctl.browser));
}

/**
 * 出错时把报错里带的 browser/context/page 接回全局状态。
 * 探索阶段：流程没走到最后一步就失败时，浏览器保持打开，留给人工查看/接手。
 */
function retainBrowser(e) {
  const ctl = S.ctl || {};
  const b = (e && e.browser) || ctl.browser;
  if (browserAlive(b)) S.browser = b;
  const c = (e && e.context) || ctl.context;
  if (c) S.context = c;
  const p = (e && e.page) || ctl.page;
  if (p) S.page = p;
}

function retainWorkerBrowser(w, e) {
  const ctl = w.ctl || {};
  const b = (e && e.browser) || ctl.browser || w.browser;
  if (browserAlive(b)) w.browser = b;
  const c = (e && e.context) || ctl.context || w.context;
  if (c) w.context = c;
  const p = (e && e.page) || ctl.page || w.page;
  if (p) w.page = p;
}

/** 关闭并移除一个队列槽位；只动这个槽位自己的浏览器，不影响其他槽位。 */
async function closeQueueWorker(w) {
  if (w._timer) { clearTimeout(w._timer); w._timer = null; }
  try { if (w.browser) await w.browser.close(); } catch {}
  try { if (w.ctl && w.ctl.browser && w.ctl.browser !== w.browser) await w.ctl.browser.close(); } catch {}
  Q.workers = Q.workers.filter((x) => x !== w);
  frameCache.delete(String(w.slot));
  frameCache.delete(w.slot);
  if (w.item && w.item.slot === w.slot) { w.item.slot = 0; persistQueue(); }
}

async function resetAll() {
  clearSingleDeadline();
  killAllProcs();
  REBIND_Q.stopRequested = true; REBIND_Q.running = false;
  for (const w of [...REBIND_Q.workers]) await closeRebindBatchWorker(w);
  for (const w of [...Q.workers]) await closeQueueWorker(w);
  await cleanupBrowser();
  unlinkQuiet(S._rebindProtoStateFile);
  S.id = null; S.engine = 'chrome'; S.phase = 'idle';
  for (const k of STEP_NAMES) S.steps[k] = 'pending';
  S.logs = []; S.email = ''; S.newSecret = ''; S.otpauth = ''; S.codexCallback = ''; S.error = ''; S.startedAt = 0;
  S.creds = null;
  S.currentItem = null;
  S.codexAccount = '';
  S.rebind = emptyRebindState();
  S._rebindMailCreds = null;
  S._rebindSentAtSec = 0;
  S._rebindProtoStateFile = '';
}

function queueRunning() {
  return !!(S.queue && S.queue.running);
}

// ---------------- 长期设置：2FA 网站 ----------------

function settingsSnapshot() {
  return store.loadSettings();
}

async function handleSettingsSave(req, res) {
  const b = await readBody(req);
  const cur = store.saveSettings({
    twofaSiteUrl: b.twofaSiteUrl !== undefined ? String(b.twofaSiteUrl).trim() : undefined,
    siteEmail: b.siteEmail !== undefined ? String(b.siteEmail).trim() : undefined,
    sitePassword: b.sitePassword !== undefined ? String(b.sitePassword) : undefined,
    queueSlots: b.queueSlots !== undefined ? b.queueSlots : undefined,
    exportSlots: b.exportSlots !== undefined ? b.exportSlots : undefined,
    keepAliveMinutes: b.keepAliveMinutes !== undefined ? b.keepAliveMinutes : undefined,
    protocolProxy: b.protocolProxy !== undefined ? String(b.protocolProxy).trim() : undefined,
    protocolProxyPool: b.protocolProxyPool !== undefined ? String(b.protocolProxyPool) : undefined,
    protocolSlots: b.protocolSlots !== undefined ? b.protocolSlots : undefined,
    protocolTimeoutSec: b.protocolTimeoutSec !== undefined ? b.protocolTimeoutSec : undefined,
    protocolPython: b.protocolPython !== undefined ? String(b.protocolPython).trim() : undefined,
    autoCheckUpdate: b.autoCheckUpdate !== undefined ? !!b.autoCheckUpdate : undefined,
    ignoredUpdateSha: b.ignoredUpdateSha !== undefined ? String(b.ignoredUpdateSha || '').trim() : undefined,
  });
  json(res, 200, { ok: true, settings: cur });
}

// ---------------- 自动检测更新 ----------------

let UPDATING = false;

function hasAnyRunningTask() {
  return !!(
    UPDATING ||
    ['phase1', 'codex', 'rebind_running'].includes(S.phase) ||
    S.codexBusy ||
    Q.running ||
    (Q.workers && Q.workers.length > 0) ||
    REBIND_Q.running ||
    (REBIND_Q.workers && REBIND_Q.workers.length > 0) ||
    EXPORT.running ||
    ALIVE.running
  );
}

async function handleUpdateStatus(req, res, u) {
  const force = u && u.query && (u.query.force === '1' || u.query.force === 'true');
  const info = await updater.checkForUpdate({ force });
  const st = store.loadSettings();
  const ignored = !!(
    info.remoteFullSha &&
    st.ignoredUpdateSha &&
    (st.ignoredUpdateSha === info.remoteFullSha || st.ignoredUpdateSha === info.remoteSha)
  );
  json(res, 200, {
    ...info,
    autoCheckUpdate: st.autoCheckUpdate,
    ignored,
    shouldPrompt: !!(info.ok && info.hasUpdate && !ignored),
  });
}

async function handleUpdateDismiss(req, res) {
  const b = await readBody(req);
  const sha = String(b.sha || '').trim();
  store.saveSettings({ ignoredUpdateSha: sha });
  json(res, 200, { ok: true, ignoredUpdateSha: sha });
}

async function handleUpdateApply(req, res) {
  if (hasAnyRunningTask()) {
    return json(res, 409, { error: '当前有任务正在运行，请先等待结束或取消后再更新。' });
  }
  const b = await readBody(req);
  UPDATING = true;
  let r;
  try {
    r = await updater.applyUpdate({ onLog: (m) => pushLog('[更新] ' + m) });
  } finally {
    UPDATING = false;
  }
  if (!r.ok) {
    return json(res, 400, { ok: false, error: r.message, code: r.code, repoUrl: r.repoUrl || '' });
  }
  store.saveSettings({ ignoredUpdateSha: '' });
  const wantRestart = b.restart !== false && r.updated;
  json(res, 200, { ...r, restarting: wantRestart });
  if (wantRestart) {
    setTimeout(() => {
      let spawned = false;
      const doRestart = () => {
        if (spawned) return;
        spawned = true;
        try {
          const child = require('child_process').spawn(
            process.execPath,
            ['--use-env-proxy', path.join(__dirname, 'server.js')],
            {
              cwd: __dirname,
              detached: true,
              stdio: 'ignore',
              windowsHide: true,
              env: { ...process.env, NOAUTO: '1' },
            }
          );
          child.unref();
        } catch {}
        process.exit(0);
      };
      try { if (typeof server.closeAllConnections === 'function') server.closeAllConnections(); } catch {}
      try { server.close(doRestart); } catch { doRestart(); }
      setTimeout(doRestart, 2000).unref();
    }, 250);
  }
}

// ---------------- 单账号 ----------------

async function handleStart(req, res) {
  const b = await readBody(req);
  const engine = normEngine(b.engine);
  const email = String(b.email || '').trim();
  const password = String(b.password || '');
  const oldSecret = String(b.oldSecret || '').trim();
  const st = store.loadSettings();
  const useSite = b.useTwofaSite !== undefined ? !!b.useTwofaSite : true;
  const twofaSiteUrl = String(b.twofaSiteUrl || '').trim() || (useSite ? st.twofaSiteUrl : '');
  const siteEmail = String(b.siteEmail || '').trim() || (useSite ? st.siteEmail : '');
  const sitePassword = String(b.sitePassword || '') || (useSite ? st.sitePassword : '');

  if (!email || !password) return json(res, 400, { error: '请填写账号（邮箱）和密码' });

  const oldSecretNorm = oldSecret ? totp.normalizeSecret(oldSecret) : '';
  if (engine === 'protocol' && !oldSecretNorm) {
    return json(res, 400, { error: '纯协议模式必须填写当前 2FA 密钥（不支持从 2FA 网站读取）。' });
  }
  if (!oldSecretNorm && !twofaSiteUrl) {
    return json(res, 400, { error: '请填写当前的 2FA 密钥，或填写 2FA 网站地址。' });
  }
  if (oldSecretNorm) {
    try { totp.generate(oldSecretNorm); } catch (e) { return json(res, 400, { error: '当前 2FA 密钥无效：' + e.message }); }
  }

  if (S.phase === 'phase1' || S.phase === 'codex' || S.phase === 'rebind_running' || S.phase === 'rebind_code' || rebindBatchBusy()) return json(res, 409, { error: '当前有任务在进行，请稍候或先取消。' });
  if (queueRunning()) return json(res, 409, { error: '队列正在执行，请等它结束或先停止。' });
  if (S.sub2ExportBusy) return json(res, 409, { error: '正在导出 sub2api JSON，请稍候。' });
  if (Q.workers.length) return json(res, 409, { error: '队列还有 ' + Q.workers.length + ' 个活跃槽位；请先释放后再启动单账号。' });

  await resetAll();

  // 把「邮箱 + 密码 + 当前密钥」记进本地仓库
  try { store.addOrUpdate({ email, password, secret: oldSecretNorm || undefined }); } catch {}

  S.id = 't' + Date.now().toString(36);
  S.engine = engine;
  S.phase = 'phase1';
  S.email = email;
  S.newSecret = '';
  S.otpauth = '';
  S.startedAt = Date.now();
  S.logs = [];
  S.ctl = makeCtl();
  S.creds = { email, password, secret: oldSecretNorm, twofaSiteUrl, siteEmail, sitePassword };

  if (engine === 'protocol') {
    const proxy = protocolLib.resolveProxy(st, 0);
    pushLog('开始（纯协议模式）：' + email + '（代理：' + protocolLib.redactProxy(proxy) + '）');
    (async () => {
      try {
        S.steps.login = 'active';
        const r = await protocolLib.protocolRotate2fa({
          email,
          password,
          totpSecret: oldSecretNorm,
          proxy,
          timeoutSec: st.protocolTimeoutSec,
          logoutAll: true,
          mailCreds: mailCredForProtocol(email),
          pythonPath: st.protocolPython,
          onLog: (m) => pushLog('[纯协议] ' + m),
          onPendingSecret: (sec) => {
            store.savePendingEnroll({ email, secret: sec, mode: 'protocol', createdAt: new Date().toISOString() });
            pushLog('[纯协议] 已暂存候选新 2FA 密钥（data/pending-enroll.json）');
          },
          onSpawn: trackProc,
        });
        if (r && r.mail_refresh_token) saveRotatedMailToken(email, r.mail_refresh_token);
        if (!r.ok || !r.new_secret) {
          throw new Error(r.message || '纯协议改 2FA 失败');
        }
        const newSecret = totp.normalizeSecret(r.new_secret);
        S.steps.login = 'done';
        S.steps.security = 'done';
        S.steps.mfa = 'done';
        store.addOrUpdate({ email, password, secret: newSecret, planType: r.plan_type || undefined });
        store.clearPendingEnroll();
        try { store.markTwofaChanged(email); } catch {}
        S.steps.save = 'done';
        S.steps.logoutother = 'done';
        S.newSecret = newSecret;
        S.otpauth = store.buildOtpauth(email, newSecret);
        S.phase = 'done';
        pushLog('纯协议修改 2FA 完成 ✅ 新密钥已保存到 data/accounts.json');
      } catch (e) {
        if (S.phase !== 'cancelled') {
          S.error = String((e && e.message) || e);
          S.phase = 'error';
          pushLog('纯协议改 2FA 出错：' + S.error);
        }
      }
    })();
    return json(res, 200, { ok: true, id: S.id, engine });
  }

  pushLog('开始（无痕 Chrome）：' + email + '（登录成功后通过 mfa/enroll 生成并激活新 TOTP；旧验证器会在新验证器激活后自动被替换）');

  (async () => {
    try {
      const r = await runPhase1(S.creds, S.ctl);
      S.browser = r.browser; S.context = r.context; S.page = r.page;
      S.newSecret = r.newSecret;
      S.otpauth = store.buildOtpauth(email, S.newSecret);
      S.phase = 'ready';
      armSingleDeadline();
      pushLog('第一阶段完成 ✅ 浏览器保留 ' + store.loadSettings().keepAliveMinutes + ' 分钟倒计时（到点自动关闭）；可去 Codex 回传，或直接到 sub2api 导出。');
    } catch (e) {
      retainBrowser(e);
      S.error = e.message;
      S.phase = 'error';
      pushLog('出错：' + e.message);
      if (browserIsOpen()) {
        pushLog('浏览器保持打开（停在出错页面）—— 可手动查看/操作；确认结束后点「取消并关闭浏览器」。');
      }
    }
  })();

  json(res, 200, { ok: true, id: S.id, engine });
}

// ---------------- 队列 ----------------

const QUEUE_ID = () => 'q' + Math.random().toString(36).slice(2, 10);

async function handleQueueAdd(req, res) {
  const b = await readBody(req);
  const text = String(b.text || '');
  const parsed = parseAccountLines(text);
  if (!parsed.items.length) {
    return json(res, 400, { error: '没有可解析的账号行。每行格式：邮箱----密码----2FA密钥（没密钥时可只写 邮箱----密码，用 2FA 网站取码）' });
  }

  const q = queueObj();
  // 已结束（回传/导出/失败/过期）的同名账号允许重新加入队列（取代旧记录），等待中/进行中的算重复
  const known = new Map();
  for (const x of q.items) known.set(String(x.email || '').toLowerCase(), x);
  let added = 0, dup = 0, replaced = 0;
  for (const it of parsed.items) {
    const key = it.email.toLowerCase();
    const prev = known.get(key);
    if (prev && !['consumed', 'failed', 'expired', 'returned'].includes(prev.status)) { dup++; continue; }
    if (prev) { q.items = q.items.filter((x) => x !== prev); replaced++; }
    q.items.push({
      id: QUEUE_ID(), email: it.email, password: it.password,
      secret: it.secret ? totp.normalizeSecret(it.secret) : '',
      status: 'pending', step: '', error: '', newSecret: '', addedAt: new Date().toISOString(), slot: 0,
    });
    known.set(key, q.items[q.items.length - 1]);
    added++;
  }
  persistQueue();
  pushLog('队列：新增 ' + added + ' 个账号' + (dup ? '（跳过重复 ' + dup + ' 个）' : '') + (replaced ? '（替换已结束记录 ' + replaced + ' 个）' : ''));
  json(res, 200, { ok: true, added, dup, total: q.items.length, errors: parsed.errors });
}

let PROTO_PROXY_SEQ = 0;

function startQueueWorker(item) {
  const q = queueObj();
  const engine = q.engine || 'chrome';
  const slot = freeWorkerSlot();
  if (!slot) return false;
  const st = store.loadSettings();
  item.status = 'running'; item.step = 'login'; item.error = ''; item.newSecret = ''; item.slot = slot;
  persistQueue();

  const creds = {
    email: item.email, password: item.password, secret: item.secret || '',
    twofaSiteUrl: st.twofaSiteUrl, siteEmail: st.siteEmail, sitePassword: st.sitePassword,
  };
  const w = {
    slot, itemId: item.id, item, email: item.email, engine, status: 'running', error: '',
    startedAt: Date.now(), updatedAt: Date.now(), creds,
    browser: null, context: null, page: null, ctl: null,
  };
  w.ctl = makeWorkerCtl(w);
  Q.workers.push(w);

  if (engine === 'protocol') {
    const proxy = protocolLib.resolveProxy(st, PROTO_PROXY_SEQ++);
    pushLog('[纯协议槽位' + slot + '] 开始：' + item.email + '（代理：' + protocolLib.redactProxy(proxy) + '）');
    (async () => {
      try {
        try { store.addOrUpdate({ email: item.email, password: item.password, secret: item.secret || undefined }); } catch {}
        const r = await protocolLib.protocolRotate2fa({
          email: item.email,
          password: item.password,
          totpSecret: item.secret,
          proxy,
          timeoutSec: st.protocolTimeoutSec,
          logoutAll: true,
          mailCreds: mailCredForProtocol(item.email),
          pythonPath: st.protocolPython,
          onLog: (m) => pushLog('[纯协议槽位' + slot + '] ' + m),
          onPendingSecret: (sec) => {
            store.savePendingEnroll({ email: item.email, secret: sec, mode: 'protocol', createdAt: new Date().toISOString() });
          },
          onSpawn: trackProc,
        });
        if (r && r.mail_refresh_token) saveRotatedMailToken(item.email, r.mail_refresh_token);
        if (!Q.workers.includes(w)) return;
        if (!r.ok || !r.new_secret) throw new Error(r.message || '纯协议改 2FA 失败');
        const newSecret = totp.normalizeSecret(r.new_secret);
        store.addOrUpdate({ email: item.email, password: item.password, secret: newSecret, planType: r.plan_type || undefined });
        store.clearPendingEnroll();
        try { store.markTwofaChanged(item.email); } catch {}
        item.status = 'done'; item.step = 'done'; item.newSecret = newSecret; item.error = ''; item.slot = 0; item.via = 'protocol';
        persistQueue();
        pushLog('[纯协议槽位' + slot + '] ✅ ' + item.email + ' 已完成改 2FA');
      } catch (e) {
        if (!Q.workers.includes(w)) return;
        item.status = 'failed'; item.step = 'failed'; item.error = String((e && e.message) || e); item.slot = 0; item.via = 'protocol';
        persistQueue();
        pushLog('[纯协议槽位' + slot + '] ❌ ' + item.email + ' 失败：' + item.error);
      } finally {
        Q.workers = Q.workers.filter((x) => x !== w);
        fillQueueSlots();
        maybeFinishQueue();
      }
    })();
    return true;
  }

  pushLog('[槽位' + slot + '] 抽取新账号开始：' + item.email + '（当前槽位 ' + Q.workers.length + '/' + queueLimit() + '）');

  (async () => {
    try {
      const r = await runPhase1(creds, w.ctl);
      w.browser = r.browser; w.context = r.context; w.page = r.page;
      w.updatedAt = Date.now(); w.status = 'ready'; w.error = '';
      w.deadline = Date.now() + keepAliveMs();
      armWorkerDeadline(w);
      item.status = 'waiting'; item.step = 'waiting'; item.newSecret = r.newSecret; item.slot = slot; item.error = ''; item.via = 'chrome';
      item.deadline = w.deadline;
      persistQueue();
      pushLog('[槽位' + slot + '] ✅ ' + item.email + ' 已完成改 2FA；浏览器保留 ' + store.loadSettings().keepAliveMinutes + ' 分钟，倒计时结束自动关闭');
    } catch (e) {
      retainWorkerBrowser(w, e);
      w.status = 'error'; w.error = String((e && e.message) || e); w.updatedAt = Date.now();
      item.status = 'failed'; item.step = 'failed'; item.error = w.error; item.via = 'chrome'; persistQueue();
      // 出错也保留浏览器一会儿方便手动接手，但要设倒计时：到点自动关闭并释放槽位（避免槽位被永久占住）
      w.deadline = Date.now() + keepAliveMs();
      armWorkerDeadline(w);
      pushLog('[槽位' + slot + '] ❌ ' + item.email + ' 失败：' + w.error + '（浏览器保留 ' + store.loadSettings().keepAliveMinutes + ' 分钟供手动处理，到点自动关闭并释放槽位）');
    }
    fillQueueSlots();
    maybeFinishQueue();
  })();
  return true;
}

function currentQueueMaxSlots() {
  const q = queueObj();
  if ((q.engine || 'chrome') === 'protocol') {
    return parseInt(store.loadSettings().protocolSlots, 10) || 5;
  }
  return queueLimit();
}

function freeWorkerSlot() {
  const lim = currentQueueMaxSlots();
  for (let i = 1; i <= lim; i++) if (!Q.workers.some((w) => w.slot === i)) return i;
  return 0;
}

function fillQueueSlots() {
  const q = queueObj();
  if (!q.running) return;
  if (!q.stopRequested) {
    const lim = currentQueueMaxSlots();
    let guard = 0;
    while (Q.workers.length < lim && guard++ < lim) {
      const it = q.items.find((x) => x.status === 'pending');
      if (!it) break;
      if (!startQueueWorker(it)) break;
    }
  }
  maybeFinishQueue();
}

function maybeFinishQueue() {
  const q = queueObj();
  if (!q.running) return;
  const pending = q.items.some((x) => x.status === 'pending');
  const anyRunning = Q.workers.some((w) => w.status === 'running');
  if (q.stopRequested && !anyRunning) {
    q.running = false; persistQueue();
    if (S.phase === 'queue') S.phase = 'idle';
    pushLog('队列已停止抽取新账号' + (Q.workers.length ? '；仍有 ' + Q.workers.length + ' 个槽位保留（倒计时结束自动关闭）' : ''));
    return;
  }
  if (!pending && Q.workers.length === 0) {
    q.running = false; q.stopRequested = false; persistQueue();
    if (S.phase === 'queue') S.phase = 'idle';
    pushLog('队列全部完成 ✅');
  }
}

async function handleQueueStart(req, res) {
  const b = await readBody(req);
  const engine = normEngine(b.engine);
  const q = queueObj();
  if (q.running) return json(res, 409, { error: '队列已经在执行。' });
  if (S.phase === 'phase1' || S.phase === 'codex' || S.phase === 'rebind_running' || S.phase === 'rebind_code' || rebindBatchBusy()) return json(res, 409, { error: '当前有单账号或批量换绑任务在进行。' });
  if (S.sub2ExportBusy) return json(res, 409, { error: '正在导出 sub2api JSON，请稍候。' });
  const pending = q.items.filter((x) => x.status === 'pending');
  if (!pending.length) return json(res, 400, { error: '队列里没有待抽取的账号（已处理过的账号不会被重复抽取）。' });

  const st = store.loadSettings();
  const needSite = pending.filter((x) => !x.secret);
  if (engine === 'protocol' && needSite.length) {
    return json(res, 400, { error: '纯协议模式要求所有待执行账号都带 2FA 密钥（有 ' + needSite.length + ' 个缺失）。' });
  }
  if (needSite.length && !st.twofaSiteUrl) {
    return json(res, 400, { error: '有 ' + needSite.length + ' 个账号没填 2FA 密钥，且没有配置「2FA 网站」。请在「2FA 网站（长期保留）」里填地址。' });
  }

  await cleanupBrowser(); // 关闭单账号流程遗留的浏览器（不动队列槽位；额度仍在仓库里）
  S.phase = 'queue'; S.error = ''; S.codexAccount = ''; S.codexCallback = ''; S.startedAt = Date.now();
  for (const k of STEP_NAMES) S.steps[k] = 'pending';
  q.engine = engine;
  q.running = true; q.stopRequested = false; persistQueue();
  const maxW = currentQueueMaxSlots();
  pushLog(`队列开始执行（${engine === 'protocol' ? '纯协议' : '无痕 Chrome'}）：最多同时 ${maxW} 个槽位，待抽取 ${pending.length} 个账号。`);
  fillQueueSlots();
  json(res, 200, { ok: true, engine, maxWorkers: maxW });
}

async function handleQueueStop(req, res) {
  const q = queueObj();
  if (q.running) {
    q.stopRequested = true; persistQueue();
    pushLog('已请求停止队列：不再抽取新账号；已开始的会继续到“待回传/失败”。');
    maybeFinishQueue();
  }
  json(res, 200, { ok: true });
}

async function handleQueueClear(req, res) {
  const q = queueObj();
  if (q.running) return json(res, 409, { error: '队列正在执行，请先停止。' });
  if (Q.workers.length) return json(res, 409, { error: '还有活跃的浏览器槽位（' + Q.workers.length + ' 个），请先等回传消耗或点「取消并关闭浏览器」。' });
  const mode = String((await readBody(req)).mode || 'all');
  if (mode === 'done') q.items = q.items.filter((x) => !['consumed', 'failed', 'expired', 'returned', 'done'].includes(x.status));
  else q.items = [];
  persistQueue();
  json(res, 200, { ok: true, total: q.items.length });
}

async function handleQueueRemove(req, res) {
  const b = await readBody(req);
  const q = queueObj();
  const id = String(b.id || '');
  if (Q.workers.some((w) => w.itemId === id)) return json(res, 409, { error: '该账号正在浏览器槽位中，不能移除。' });
  const before = q.items.length;
  q.items = q.items.filter((x) => x.id !== id);
  persistQueue();
  json(res, 200, { ok: q.items.length !== before });
}

// ---------------- 账号仓库 ----------------

function mailCredForProtocol(email) {
  const mc = store.getMailCred(email);
  if (!mc) return null;
  return {
    email: mc.email || String(email || '').trim().toLowerCase(),
    client_id: mc.clientId,
    refresh_token: mc.refreshToken,
    mail_server: mc.mailServer || mailOtp.DEFAULT_MAIL_SERVER,
  };
}

function saveRotatedMailToken(email, newRt) {
  const rt = String(newRt || '').trim();
  if (!email || !rt) return;
  try { store.saveMailCred(email, { refreshToken: rt }); } catch {}
}

function vaultSnapshot() {
  const rebindHist = store.loadRebindHistory();
  return {
    accounts: store.list().map((a) => {
      const emailHistory = store.buildEmailHistory(a, rebindHist);
      const tMeta = store.tokenMeta(a.email);
      const mMeta = store.mailCredMeta(a.email);
      return {
        email: a.email, password: a.password || '', secret: a.secret || '',
        otpauth: a.otpauth || '', createdAt: a.createdAt || '', updatedAt: a.updatedAt || '',
        twofaChangedAt: a.twofaChangedAt || '', quotaUsedAt: a.quotaUsedAt || '',
        planType: a.planType || '', planExpiresAt: a.planExpiresAt || '', planUpdatedAt: a.planUpdatedAt || '',
        exportedAt: (store.exportInfo(a.email) || {}).exportedAt || '',
        exportedMode: (store.exportInfo(a.email) || {}).mode || '',
        previousEmail: a.previousEmail || (emailHistory[0] && emailHistory[0].oldEmail) || '',
        emailReboundAt: a.emailReboundAt || (emailHistory[0] && emailHistory[0].at) || '',
        emailHistory,
        category: a.category || '',
        note: a.note || '',
        healthStatus: a.healthStatus || '',
        healthMessage: a.healthMessage || '',
        healthCheckedAt: a.healthCheckedAt || '',
        healthSource: a.healthSource || '',
        hasCachedToken: tMeta.hasCachedToken,
        cachedTokenKind: tMeta.cachedTokenKind,
        cachedTokenAt: tMeta.cachedTokenAt,
        accessValid: tMeta.accessValid,
        hasMailCred: mMeta.hasMailCred,
        mailCredAt: mMeta.mailCredAt,
      };
    }),
  };
}

async function handleVaultMeta(req, res) {
  const b = await readBody(req);
  const email = String(b.email || '').trim();
  if (!email) return json(res, 400, { error: '缺少邮箱' });
  const rec = store.updateMeta(email, {
    category: b.category !== undefined ? String(b.category) : undefined,
    note: b.note !== undefined ? String(b.note) : undefined,
  });
  if (!rec) return json(res, 404, { error: '仓库里没有找到该账号' });
  json(res, 200, { ok: true, email: rec.email, category: rec.category || '', note: rec.note || '' });
}

async function handleVaultCategory(req, res) {
  const b = await readBody(req);
  const emails = Array.isArray(b.emails) ? b.emails : [];
  if (!emails.length) return json(res, 400, { error: '请选择至少一个账号' });
  const count = store.batchSetCategory(emails, String(b.category || ''));
  json(res, 200, { ok: true, count, category: String(b.category || '').trim().slice(0, 32) });
}

async function handleVaultMailCredsImport(req, res) {
  const b = await readBody(req);
  const rawText = String(b.text || '');
  const onlyExisting = b.onlyExisting !== undefined ? !!b.onlyExisting : true;
  const mailServer = String(b.mailServer || '').trim() || mailOtp.DEFAULT_MAIL_SERVER;
  const lines = rawText.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
  if (!lines.length) return json(res, 400, { error: '请粘贴至少一行邮箱接码凭证' });

  const vaultSet = new Set(store.list().map((a) => String(a.email || '').trim().toLowerCase()).filter(Boolean));
  let matched = 0;
  let savedExtra = 0;
  let skippedUnmatched = 0;
  const errors = [];

  for (let i = 0; i < lines.length; i++) {
    const parsed = mailOtp.parseNewMailInput(lines[i]);
    if (!parsed || !parsed.hasAutoToken) {
      errors.push(`第 ${i + 1} 行：未识别到有效 clientId + refreshToken`);
      continue;
    }
    const inVault = vaultSet.has(parsed.email);
    if (onlyExisting && !inVault) {
      skippedUnmatched++;
      continue;
    }
    const savedRec = store.saveMailCred(parsed.email, {
      clientId: parsed.clientId,
      refreshToken: parsed.refreshToken,
      mailPassword: parsed.mailPassword || '',
      mailServer,
    });
    if (!savedRec) {
      errors.push(`第 ${i + 1} 行：保存失败（${parsed.email}）`);
      continue;
    }
    if (inVault) matched++;
    else savedExtra++;
  }

  const saved = matched + savedExtra;
  pushLog(`导入邮箱收件凭证：保存 ${saved} 条（匹配仓库 ${matched}` + (savedExtra ? ` · 额外保存 ${savedExtra}` : '') + (skippedUnmatched ? ` · 跳过未入库 ${skippedUnmatched}` : '') + (errors.length ? ` · 异常 ${errors.length}` : '') + '）');
  json(res, 200, { ok: true, saved, matched, savedExtra, skippedUnmatched, errors });
}

async function handleVaultMailCredsSet(req, res) {
  const b = await readBody(req);
  const email = String(b.email || '').trim();
  if (!email || !isValidEmail(email)) return json(res, 400, { error: '缺少有效邮箱' });
  if (b.clear) {
    store.clearMailCred(email);
    pushLog(`已清除邮箱收件凭证：${email}`);
    return json(res, 200, { ok: true, cleared: true, hasMailCred: false });
  }
  const mailServer = String(b.mailServer || '').trim() || mailOtp.DEFAULT_MAIL_SERVER;
  let clientId = String(b.clientId || '').trim();
  let refreshToken = String(b.refreshToken || '').trim();
  let mailPassword = b.mailPassword !== undefined ? String(b.mailPassword || '') : undefined;

  const raw = String(b.raw || '').trim();
  if (raw) {
    const parsed = mailOtp.parseNewMailInput(raw);
    if (!parsed || !parsed.hasAutoToken) {
      return json(res, 400, { error: '格式不正确：请输入 邮箱----clientId----refreshToken 或 邮箱----邮箱密码----clientId----refreshToken' });
    }
    if (parsed.email !== email.toLowerCase()) {
      return json(res, 400, { error: `接码串中的邮箱（${parsed.email}）与当前账号（${email}）不一致` });
    }
    clientId = parsed.clientId;
    refreshToken = parsed.refreshToken;
    mailPassword = parsed.mailPassword || '';
  }

  if (!clientId || !refreshToken) {
    return json(res, 400, { error: '缺少 clientId 或 refreshToken' });
  }
  const savedRec = store.saveMailCred(email, { clientId, refreshToken, mailPassword, mailServer });
  if (!savedRec) return json(res, 400, { error: '保存邮箱收件凭证失败' });
  pushLog(`已保存邮箱收件凭证：${email}`);
  json(res, 200, { ok: true, hasMailCred: true, mailCredAt: savedRec.updatedAt });
}

async function handleVaultCheckAlive(req, res) {
  if (ALIVE.running) return json(res, 409, { error: '测活任务正在进行中，请稍候或先停止。' });
  const b = await readBody(req);
  const allowLogin = !!b.allowLogin;
  const wantEmails = Array.isArray(b.emails)
    ? b.emails.map((x) => String(x || '').trim()).filter(Boolean)
    : [];
  const allAccounts = store.list();
  const targets = wantEmails.length
    ? allAccounts.filter((a) => wantEmails.some((e) => e.toLowerCase() === String(a.email).toLowerCase()))
    : allAccounts;
  if (!targets.length) return json(res, 400, { error: '没有可测活的账号' });

  const st = store.loadSettings();
  const concurrency = Math.min(Math.max(1, parseInt(st.protocolSlots, 10) || 5), Math.min(20, targets.length));

  ALIVE.running = true;
  ALIVE.cancel = false;
  ALIVE.allowLogin = allowLogin;
  ALIVE.concurrency = concurrency;
  ALIVE.total = targets.length;
  ALIVE.done = 0;
  ALIVE.active = 0;
  ALIVE.startedAt = Date.now();
  ALIVE.finishedAt = 0;
  ALIVE.stats = { alive: 0, banned: 0, token_expired: 0, no_token: 0, bad_password: 0, bad_2fa: 0, need_verify: 0, error: 0 };
  ALIVE.results = [];

  pushLog(`开始一键测活：${targets.length} 个账号 · 并发 ${concurrency} · ${allowLogin ? '无缓存/过期允许重登' : '仅使用缓存 Token（免登录）'}`);

  (async () => {
    const queue = targets.slice();
    let idx = 0;
    let active = 0;
    await new Promise((resolve) => {
      let doneAll = false;
      const finish = () => {
        if (!doneAll && active === 0 && (queue.length === 0 || ALIVE.cancel)) {
          doneAll = true;
          resolve();
        }
      };
      const pump = () => {
        if (doneAll) return;
        while (active < concurrency && queue.length && !ALIVE.cancel) {
          const acc = queue.shift();
          const curIdx = idx++;
          active++;
          ALIVE.active = active;
          (async () => {
            const cached = store.getToken(acc.email) || {};
            const proxy = protocolLib.resolveProxy(st, curIdx);
            const r = await protocolLib.protocolProbeAlive({
              email: acc.email,
              password: allowLogin ? (acc.password || '') : '',
              totpSecret: allowLogin ? (acc.secret || '') : '',
              accessToken: cached.accessToken || '',
              sessionToken: cached.sessionToken || '',
              refreshToken: cached.refreshToken || '',
              allowLogin,
              mailCreds: allowLogin ? mailCredForProtocol(acc.email) : null,
              proxy,
              timeoutSec: st.protocolTimeoutSec,
              pythonPath: st.protocolPython,
              onSpawn: trackProc,
            });
            if (r && r.mail_refresh_token) saveRotatedMailToken(acc.email, r.mail_refresh_token);
            if (ALIVE.cancel) return;
            const status = r.status || (r.ok ? 'error' : 'error');
            const message = r.message || (r.ok ? '' : '测活失败');
            const source = r.source || '';
            if (r.access_token || r.session_token || r.refresh_token) {
              store.saveToken(acc.email, {
                accessToken: r.access_token || '',
                sessionToken: r.session_token || '',
                refreshToken: r.refresh_token || '',
                source: source || 'probe_alive',
              });
            }
            store.updateHealth(acc.email, {
              status,
              message,
              source,
              planType: r.plan_type || '',
              planExpiresAt: r.active_until || '',
            });
            ALIVE.done++;
            ALIVE.stats[status] = (ALIVE.stats[status] || 0) + 1;
            ALIVE.results.push({ email: acc.email, status, message, planType: r.plan_type || '', source });
            if (ALIVE.results.length > 200) ALIVE.results.shift();
            if (status === 'banned' || status === 'bad_password' || status === 'bad_2fa') {
              pushLog(`[测活] ${acc.email} → ${status}：${message}`);
            }
          })().catch((e) => {
            if (ALIVE.cancel) return;
            store.updateHealth(acc.email, { status: 'error', message: String((e && e.message) || e), source: 'probe' });
            ALIVE.done++;
            ALIVE.stats.error = (ALIVE.stats.error || 0) + 1;
          }).finally(() => {
            active--;
            ALIVE.active = active;
            pump();
            finish();
          });
        }
        finish();
      };
      pump();
    });
    ALIVE.running = false;
    ALIVE.active = 0;
    ALIVE.finishedAt = Date.now();
    pushLog(`测活完成：存活 ${ALIVE.stats.alive} · 封号 ${ALIVE.stats.banned} · 无缓存/过期 ${(ALIVE.stats.no_token || 0) + (ALIVE.stats.token_expired || 0)} · 密码/2FA错 ${(ALIVE.stats.bad_password || 0) + (ALIVE.stats.bad_2fa || 0)} · 需验证/错误 ${(ALIVE.stats.need_verify || 0) + (ALIVE.stats.error || 0)}`);
  })();

  json(res, 200, { ok: true, total: targets.length, concurrency, allowLogin });
}

async function handleVaultCheckAliveStop(req, res) {
  if (ALIVE.running) {
    ALIVE.cancel = true;
    killAllProcs();
    pushLog('已请求停止测活任务');
  }
  json(res, 200, { ok: true });
}

/** 只把账号行存进仓库（不执行任何浏览器操作）。 */
async function handleVaultAdd(req, res) {
  const b = await readBody(req);
  const text = String(b.text || '');
  const category = b.category !== undefined ? String(b.category).trim().slice(0, 32) : '';
  const parsed = parseAccountLines(text);
  if (!parsed.items.length) return json(res, 400, { error: '没有可解析的账号行（邮箱----密码----2FA密钥）' });
  let added = 0;
  for (const it of parsed.items) {
    try {
      const payload = { email: it.email, password: it.password, secret: totp.normalizeSecret(it.secret) };
      if (category) payload.category = category;
      store.addOrUpdate(payload);
      added++;
    } catch {}
  }
  json(res, 200, { ok: true, added, errors: parsed.errors });
}

async function handleVaultDelete(req, res) {
  const b = await readBody(req);
  const email = String(b.email || '').trim();
  if (!email) return json(res, 400, { error: '缺少邮箱' });
  const ok = store.remove(email);
  json(res, 200, { ok });
}

async function handleCodex(req, res) {
  const b = await readBody(req);
  const link = String(b.link || '').trim();
  const wantEmail = String(b.email || '').trim().toLowerCase();
  if (!link) return json(res, 400, { error: '请粘贴 Codex 登录链接。' });
  if (!/^https?:\/\//i.test(link)) return json(res, 400, { error: 'Codex 登录链接应该以 https:// 开头。' });
  if (S.codexBusy) return json(res, 409, { error: '正在处理上一个 Codex 链接，请稍候。' });

  // 选择账号：不再有「回传额度」门槛。优先：指定账号 → 单账号 ready → 等待回传的槽位 → 仓库里任意有密钥的账号
  let target = null;
  if (wantEmail) {
    const rec = store.find(wantEmail);
    if (!rec) return json(res, 409, { error: '账号仓库里没有 ' + wantEmail });
    target = { email: rec.email, record: rec };
  }
  if (!target && S.phase === 'ready' && S.creds) {
    const rec = store.find(S.creds.email);
    if (rec) target = { email: rec.email, record: rec };
  }
  if (!target) {
    const w = Q.workers.find((x) => x.status === 'ready' && x.page);
    if (w) { const rec = store.find(w.email); if (rec) target = { email: rec.email, record: rec }; }
  }
  if (!target) {
    const rec = store.list().find((a) => a.secret && a.password);
    if (rec) target = { email: rec.email, record: rec };
  }
  if (!target || !target.record.secret) return json(res, 409, { error: '没有可用于回传的账号（仓库里需要有密码和 2FA 密钥的账号）。' });

  const worker = workerByEmail(target.email);
  const useWorker = !!(worker && (worker.status === 'ready' || worker.status === 'exporting') && worker.page);
  const useSinglePage = !useWorker && !!(S.phase === 'ready' && S.page && S.creds &&
    String(S.creds.email).toLowerCase() === String(target.email).toLowerCase());
  const q = queueObj();

  const runId = ++S.codexRunId;
  S.codexBusy = true;
  if (S.phase !== 'queue') S.phase = 'codex';
  S.steps.codex = 'active';
  S.codexAccount = target.email;
  pushLog('收到 Codex 登录链接，用账号 ' + target.email + '（' +
    (useWorker ? '槽位' + worker.slot + ' 已登录的浏览器' : (useSinglePage ? '当前已登录的浏览器' : '新建无痕浏览器登录')) + '）…');

  (async () => {
    const stale = () => runId !== S.codexRunId || (S.ctl && S.ctl.cancelled);
    try {
      let cb;
      if (useWorker) {
        worker.status = 'codex'; worker.updatedAt = Date.now();
        if (worker.item) { worker.item.status = 'codex'; worker.item.step = 'codex'; persistQueue(); }
        const creds = { email: target.record.email, password: target.record.password, secret: target.record.secret, newSecret: target.record.secret };
        cb = await runCodexLink(worker.page, link, creds, worker.ctl);
      } else if (useSinglePage) {
        cb = await runCodexLink(S.page, link, S.creds, S.ctl);
      } else {
        const creds = { email: target.record.email, password: target.record.password, secret: target.record.secret, newSecret: target.record.secret };
        await cleanupBrowser();
        if (stale()) return;
        S.ctl = makeCtl();
        const r = await runCodexStandalone(link, creds, S.ctl);
        if (stale()) {
          await closeBrowserFast(r.browser, 2000);
          return;
        }
        cb = r.callback;
        S.browser = r.browser; S.page = r.page;
      }
      if (stale()) return;
      S.codexCallback = cb;
      S.steps.codex = 'done';
      pushLog('已拿到 Codex 回调链接 ✅（' + target.email + '）');
      const qit = q.items.find((x) => String(x.email).toLowerCase() === String(target.email).toLowerCase());
      if (qit) { qit.status = 'returned'; qit.step = 'returned'; qit.error = ''; persistQueue(); }
      S.error = '';
      if (useWorker) {
        pushLog('槽位' + worker.slot + ' 回传完成 → 自动关闭该槽位浏览器并抽取下一个新账号补位。');
        await closeQueueWorker(worker);
        if (q.running) { S.phase = 'queue'; fillQueueSlots(); } else { S.phase = 'idle'; maybeFinishQueue(); }
      } else if (useSinglePage) {
        pushLog('回传完成，自动关闭浏览器。');
        await cleanupBrowser();
        clearSingleDeadline();
        S.phase = 'done';
      } else {
        pushLog('回传完成。');
        await cleanupBrowser();
        if (q.running) { S.phase = 'queue'; fillQueueSlots(); } else S.phase = 'done';
      }
    } catch (e) {
      if (stale() || (e && e.cancelled)) {
        if (e && e.browser) await closeBrowserFast(e.browser, 2000);
        return;
      }
      if (useWorker) {
        retainWorkerBrowser(worker, e);
        worker.status = 'ready'; worker.error = e.message || String(e); worker.updatedAt = Date.now();
        if (worker.item) { worker.item.status = 'waiting'; worker.item.step = 'waiting'; worker.item.error = worker.error; }
        persistQueue();
        pushLog('槽位' + worker.slot + ' 的浏览器保持打开（可放大手动操作）；该账号仍为待回传。');
        if (S.phase !== 'queue') S.phase = 'error';
      } else {
        retainBrowser(e);
        if (S.phase !== 'queue') S.phase = 'error';
      }
      S.steps.codex = 'failed';
      S.error = e.message;
      pushLog('Codex 链接处理失败：' + e.message);
      if (browserIsOpen()) pushLog('浏览器保持打开（停在出错页面）—— 可手动查看/完成授权；确认结束后点「取消并关闭浏览器」。');
    } finally {
      if (runId === S.codexRunId) S.codexBusy = false;
      maybeFinishQueue();
    }
  })();

  json(res, 200, { ok: true, account: target.email, slot: useWorker ? worker.slot : 0 });
}

async function handleDebug(req, res) {
  const pg = activePage();
  if (!pg) return json(res, 200, { ok: false, error: 'no page' });
  try {
    const info = await pg.evaluate(() => ({
      url: location.href,
      title: document.title,
      text: (document.body ? document.body.innerText : '').slice(0, 1500),
      inputs: [...document.querySelectorAll('input')].map((x) => ({ type: x.type, name: x.name, id: x.id, visible: !!x.offsetParent })),
      buttons: [...document.querySelectorAll('button, a[role="button"], a')].slice(0, 40).map((x) => (x.innerText || '').trim().slice(0, 40)).filter(Boolean),
      cookie: !!document.querySelector('#cookie-consent'),
    }));
    await pg.screenshot({ path: path.join(__dirname, 'data', 'debug.png') });
    json(res, 200, { ok: true, ...info, shot: 'data/debug.png' });
  } catch (e) {
    json(res, 200, { ok: false, error: e.message });
  }
}

// ---------------- 导出 sub2api 导入 JSON（批量并发池） ----------------

const SUB2_EVENT = { lines: [], subs: new Set() };
function sub2Event(msg, kind) {
  const line = { t: new Date().toISOString(), msg: String(msg), kind: kind || 'log' };
  SUB2_EVENT.lines.push(line);
  if (SUB2_EVENT.lines.length > 400) SUB2_EVENT.lines.splice(0, SUB2_EVENT.lines.length - 400);
  pushLog('[导出sub2api] ' + line.msg);
  for (const fn of SUB2_EVENT.subs) { try { fn(line); } catch {} }
}
function sub2OutDir() {
  const dir = path.join(store.DATA_DIR, 'exports');
  try { fs.mkdirSync(dir, { recursive: true }); } catch {}
  return dir;
}
const EXPORT_FILE_RE = /^(?:sub2api|cockpit).*\.json$/i;
const EXPORT_CTLS = new Set();
let singlePageExportLocked = false;

function listSub2Exports() {
  try {
    const dir = sub2OutDir();
    return fs.readdirSync(dir).filter((f) => EXPORT_FILE_RE.test(f)).map((f) => {
      const full = path.join(dir, f);
      const st = fs.statSync(full);
      let accounts = 0, emails = [], mode = '', format = /^cockpit/i.test(f) ? 'cockpit' : 'sub2api';
      try {
        const j = JSON.parse(fs.readFileSync(full, 'utf8'));
        if (j && Array.isArray(j.accounts)) {
          format = 'sub2api';
          accounts = j.accounts.length;
          emails = j.accounts.map((x) => (x.credentials && x.credentials.email) || x.name || '').filter(Boolean);
          mode = j.accounts[0] && j.accounts[0].credentials && j.accounts[0].credentials.refresh_token ? 'oauth' : (j.accounts[0] && j.accounts[0].credentials && j.accounts[0].credentials.expires_at ? 'session' : '');
        } else if (Array.isArray(j)) {
          format = 'cockpit';
          accounts = j.length;
          emails = j.map((x) => (x && x.email) || '').filter(Boolean);
          mode = 'oauth';
        } else if (j && j.type === 'codex') {
          format = 'cockpit';
          accounts = 1;
          emails = j.email ? [j.email] : [];
          mode = 'oauth';
        }
      } catch {}
      return { name: f, size: st.size, mtime: st.mtime.toISOString(), accounts, emails, mode, format };
    }).sort((a, b) => b.mtime.localeCompare(a.mtime));
  } catch { return []; }
}

// 导出任务状态（内存）
const EXPORT = {
  running: false, mode: 'oauth', format: 'sub2api', engine: 'chrome', reuseCache: true,
  total: 0, done: 0, succeeded: 0, failed: 0,
  startedAt: 0, finishedAt: 0, file: '', files: [], results: [], errors: [], active: 0,
  cancel: false,
};
function exportSnapshot() {
  return {
    running: !!EXPORT.running, mode: EXPORT.mode, format: EXPORT.format, engine: EXPORT.engine, reuseCache: !!EXPORT.reuseCache,
    total: EXPORT.total, done: EXPORT.done,
    succeeded: EXPORT.succeeded, failed: EXPORT.failed, startedAt: EXPORT.startedAt, finishedAt: EXPORT.finishedAt,
    file: EXPORT.file, files: EXPORT.files || [], active: EXPORT.active,
    results: EXPORT.results.slice(-200), errors: EXPORT.errors.slice(-80),
  };
}
function sub2Snapshot() {
  return { busy: !!S.sub2ExportBusy, lines: SUB2_EVENT.lines.slice(-300), files: listSub2Exports(), export: exportSnapshot() };
}

/** 日志订阅（长轮询） */
async function handleSub2Events(req, res, u) {
  const since = Number(u.query.since || 0);
  const waited = await new Promise((resolve) => {
    if (SUB2_EVENT.lines.length > since) return resolve(true);
    let done = false;
    const fn = () => { if (!done) { done = true; SUB2_EVENT.subs.delete(fn); resolve(true); } };
    SUB2_EVENT.subs.add(fn);
    setTimeout(() => { if (!done) { done = true; SUB2_EVENT.subs.delete(fn); resolve(false); } }, 15000);
  });
  json(res, 200, { waited, total: SUB2_EVENT.lines.length, lines: SUB2_EVENT.lines.slice(since), state: sub2Snapshot() });
}

async function handleSub2Status(req, res) { json(res, 200, sub2Snapshot()); }

async function handleSub2Stop(req, res) {
  if (S.sub2ExportBusy || EXPORT.running) {
    EXPORT.cancel = true;
    for (const ctl of [...EXPORT_CTLS]) {
      ctl.cancelled = true;
      if (ctl.browser) closeBrowserFast(ctl.browser, 1500).catch(() => {});
    }
    killAllProcs();
    sub2Event('已请求停止导出，正在关闭活跃任务…');
  }
  json(res, 200, { ok: true });
}

async function handleSub2ClearFile(req, res, u) {
  const name = path.basename(String(u.query.file || ''));
  if (!EXPORT_FILE_RE.test(name)) return json(res, 400, { error: '文件名不合法' });
  const full = path.join(sub2OutDir(), name);
  try { if (fs.existsSync(full)) fs.unlinkSync(full); return json(res, 200, { ok: true }); }
  catch (e) { return json(res, 500, { error: String(e && e.message || e) }); }
}

/** 读取已生成的导出文件（给前端下载） */
async function handleSub2Download(req, res, u) {
  const name = path.basename(String(u.query.file || ''));
  if (!EXPORT_FILE_RE.test(name)) return json(res, 400, { error: '文件名不合法' });
  const full = path.join(sub2OutDir(), name);
  if (!fs.existsSync(full)) return json(res, 404, { error: '文件不存在' });
  const body = fs.readFileSync(full);
  res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': body.length, 'Cache-Control': 'no-store' });
  res.end(body);
}

/** 把多个账号打包成 sub2api 或 Cockpit Tools 导入文件（也可每账号单独成文件） */
function writeExportFile(accountsOut, mode, singleEmail, format = 'sub2api') {
  const isCockpit = format === 'cockpit';
  const doc = isCockpit ? sub2apiConv.buildCockpitDocument(accountsOut) : sub2apiConv.buildSub2apiDocument(accountsOut);
  const stamp = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14);
  const prefix = isCockpit ? 'cockpit-' : 'sub2api-';
  let name;
  if (singleEmail) {
    const slug = String(singleEmail).replace(/[^a-zA-Z0-9._-]+/g, '_').slice(0, 48);
    name = prefix + (isCockpit ? 'codex-' : (mode === 'oauth' ? 'oauth-' : 'session-')) + slug + '-' + stamp + '.json';
  } else {
    name = prefix + 'import-' + (isCockpit ? 'codex-' : (mode === 'oauth' ? 'oauth-' : 'session-')) + stamp + '-' + accountsOut.length + 'acc.json';
  }
  const full = path.join(sub2OutDir(), name);
  fs.writeFileSync(full, JSON.stringify(doc, null, 2), 'utf8');
  return name;
}

/**
 * 导出 sub2api / Cockpit Tools JSON（异步批量池）。
 * 优先级：1) 复用本地缓存凭证（0 登录） → 2) 复用已打开的单账号或队列浏览器 → 3) 独立授权（Chrome 或纯协议）。
 */
async function handleSub2Export(req, res) {
  const b = await readBody(req);
  const emails = (Array.isArray(b.emails) ? b.emails : String(b.emails || '').split(/[\s,;]+/)).map((x) => String(x || '').trim()).filter(Boolean);
  if (!emails.length) return json(res, 400, { error: '请选择要导出的账号' });
  if (S.sub2ExportBusy) return json(res, 409, { error: '上一次导出还没结束，请稍候或先点「停止导出」。' });
  if (S.phase === 'phase1' || S.phase === 'codex' || S.phase === 'rebind_running' || S.phase === 'rebind_code' || rebindBatchBusy() || queueRunning()) return json(res, 409, { error: '有任务在运行，请等它结束再导出。' });

  const format = String(b.format || 'sub2api') === 'cockpit' ? 'cockpit' : 'sub2api';
  const mode = format === 'cockpit' ? 'oauth' : (String(b.mode || 'oauth') === 'session' ? 'session' : 'oauth');
  const engine = (mode === 'oauth' && normEngine(b.engine) === 'protocol') ? 'protocol' : 'chrome';
  const reuseCache = b.reuseCache !== undefined ? !!b.reuseCache : true;
  const split = b.split === true || String(b.split || 'one') === 'split';

  S.sub2ExportBusy = true;
  SUB2_EVENT.lines = [];
  EXPORT.running = true; EXPORT.mode = mode; EXPORT.format = format; EXPORT.engine = engine; EXPORT.reuseCache = reuseCache;
  EXPORT.total = emails.length; EXPORT.done = 0; EXPORT.succeeded = 0;
  EXPORT.failed = 0; EXPORT.startedAt = Date.now(); EXPORT.finishedAt = 0; EXPORT.file = ''; EXPORT.files = []; EXPORT.results = []; EXPORT.errors = []; EXPORT.active = 0;
  EXPORT.cancel = false;
  const limit = engine === 'protocol' ? Math.max(1, parseInt(store.loadSettings().protocolSlots, 10) || 5) : exportLimit();
  sub2Event(`开始导出：${emails.length} 个账号 · 格式=${format === 'cockpit' ? 'Cockpit JSON' : 'sub2api JSON'} · 方式=${mode === 'oauth' ? 'Codex OAuth（可续期）' : 'Web session'} · 引擎=${engine === 'protocol' ? '纯协议' : '无痕 Chrome'} · 优先复用=${reuseCache ? '开' : '关'} · 并发 ${limit} · 文件=${split ? '每账号单独一个' : '合并为一个'}`);
  runExportPool(emails, mode, split, { format, engine, reuseCache }).catch((e) => { sub2Event('导出任务异常：' + (e && e.message || e)); EXPORT.running = false; S.sub2ExportBusy = false; });
  json(res, 200, { ok: true, started: true, total: emails.length, limit, mode, format, engine, reuseCache, split });
}

async function runExportPool(emails, mode, split, opts = {}) {
  const format = opts.format === 'cockpit' ? 'cockpit' : 'sub2api';
  const engine = (mode === 'oauth' && opts.engine === 'protocol') ? 'protocol' : 'chrome';
  const reuseCache = opts.reuseCache !== undefined ? !!opts.reuseCache : true;
  const st = store.loadSettings();
  const limit = engine === 'protocol' ? Math.max(1, parseInt(st.protocolSlots, 10) || 5) : exportLimit();
  const nowSec = () => Math.floor(Date.now() / 1000);
  const queue = emails.slice();
  const accountsOut = [];
  const successes = [];
  let running = 0;
  let proxyIdx = 0;

  const buildAccountObj = (tkOrSess, target, isOAuth) => {
    if (format === 'cockpit') return sub2apiConv.buildCockpitAccountFromOAuth(tkOrSess, { email: target });
    if (isOAuth) return sub2apiConv.buildSub2apiAccountFromOAuth(tkOrSess, { name: target, email: target });
    return sub2apiConv.buildSub2apiAccount(tkOrSess, { name: target });
  };

  const recordOk = (target, acc, planInfo, exp, hasRefresh, extra = {}) => {
    try { store.addOrUpdate({ email: target, planType: planInfo.planType || undefined, planExpiresAt: planInfo.planExpiresAt || undefined }); } catch {}
    accountsOut.push(acc);
    EXPORT.done++; EXPORT.succeeded++;
    const planLabel = (acc.credentials && acc.credentials.plan_type) || planInfo.planType || '';
    EXPORT.results.push({
      email: target, ok: true, mode, format, plan: planLabel,
      expiresAt: exp ? new Date(exp * 1000).toISOString() : '',
      hasRefresh: !!hasRefresh,
      ...extra,
    });
    store.markExported(target, { mode, format });
    successes.push({ email: target, account: acc });
  };

  await new Promise((resolve) => {
    let finished = false;
    const maybeDone = () => {
      if (finished) return;
      if (running === 0 && (queue.length === 0 || EXPORT.cancel)) { finished = true; resolve(); }
    };
    const next = () => {
      if (finished) return;
      while (running < limit && queue.length && !EXPORT.cancel) {
        const email = queue.shift();
        running++; EXPORT.active = running;
        work(email).catch((e) => { try { recordFail(email, String(e && e.message || e)); } catch {} }).finally(() => { running--; EXPORT.active = running; next(); maybeDone(); });
      }
      maybeDone();
    };
    const recordFail = (email, msg) => {
      EXPORT.done++; EXPORT.failed++;
      EXPORT.results.push({ email, ok: false, error: String(msg).slice(0, 400) });
      sub2Event('✗ ' + email + '：' + String(msg).split('\n')[0].slice(0, 200));
    };
    const work = async (email) => {
      if (EXPORT.cancel) return;
      const curIdx = proxyIdx++;
      const proxy = protocolLib.resolveProxy(st, curIdx);
      const rec = store.find(email);
      let target = email;
      if (!rec) {
        const hit = store.list().find((a) => String(a.email).toLowerCase() === email.toLowerCase());
        if (!hit) return recordFail(email, '账号仓库里没有这个账号（先保存账号）');
        target = hit.email;
      }
      const account = store.find(target);

      // 优先 1：复用本地缓存凭证（0 登录！）
      if (reuseCache) {
        const cached = store.getToken(target);
        if (mode === 'oauth' && cached && cached.refreshToken) {
          const validLocal = cached.accessToken && (format !== 'cockpit' || cached.idToken) && store.jwtExpSec(cached.accessToken) > nowSec() + 600;
          if (validLocal) {
            try {
              const tk = { access_token: cached.accessToken, refresh_token: cached.refreshToken, id_token: cached.idToken || '' };
              const acc = buildAccountObj(tk, target, true);
              const planInfo = sub2apiConv.planInfoFromTokens(tk);
              const exp = Number((sub2apiConv.decodeJwtPayload(tk.access_token) || {}).exp || 0);
              recordOk(target, acc, planInfo, exp, true, { reusedCache: true });
              sub2Event('✓ ' + target + '：直接复用本地缓存 OAuth 凭证导出（免登录）');
              return;
            } catch {}
          } else {
            try {
              sub2Event('▶ ' + target + '：尝试用本地缓存 refresh_token 静默续期导出（免登录）…');
              const rr = await protocolLib.protocolOAuthCodex({
                email: target, refreshToken: cached.refreshToken, refreshOnly: true,
                proxy, timeoutSec: st.protocolTimeoutSec, pythonPath: st.protocolPython, onSpawn: trackProc,
              });
              if (EXPORT.cancel) return;
              if (rr.ok && rr.tokens && rr.tokens.access_token) {
                const tk = rr.tokens;
                if (format !== 'cockpit' || tk.id_token) {
                  store.saveToken(target, { accessToken: tk.access_token, refreshToken: tk.refresh_token, idToken: tk.id_token || '', source: 'oauth_refresh' });
                  const acc = buildAccountObj(tk, target, true);
                  const planInfo = sub2apiConv.planInfoFromTokens(tk);
                  const exp = Number((sub2apiConv.decodeJwtPayload(tk.access_token) || {}).exp || 0);
                  recordOk(target, acc, planInfo, exp, !!tk.refresh_token, { reusedCache: true });
                  sub2Event('✓ ' + target + '：静默续期成功，已复用缓存导出（免登录）');
                  return;
                }
              }
              sub2Event('   缓存凭证已失效或缺少 id_token，继续走在线授权…');
            } catch (e) {
              sub2Event('   缓存续期跳过：' + String(e.message || e).slice(0, 100));
            }
          }
        } else if (mode === 'session' && format === 'sub2api' && cached && cached.accessToken && store.jwtExpSec(cached.accessToken) > nowSec() + 600) {
          try {
            const sess = { accessToken: cached.accessToken, user: { email: target } };
            const acc = buildAccountObj(sess, target, false);
            const planInfo = sub2apiConv.planInfoFromSession(sess);
            const exp = Number((sub2apiConv.decodeJwtPayload(sess.accessToken) || {}).exp || 0);
            recordOk(target, acc, planInfo, exp, false, { reusedCache: true });
            sub2Event('✓ ' + target + '：直接复用本地缓存 Web session 导出（免登录）');
            return;
          } catch {}
        }
      }

      // 优先 2a：复用当前仍开着的单账号浏览器（ready 或 rebind_done）
      const canReuseSingle = !singlePageExportLocked && browserAlive(S.browser) && S.page
        && ['ready', 'rebind_done'].includes(S.phase)
        && String(S.email || '').toLowerCase() === target.toLowerCase();
      if (canReuseSingle) {
        singlePageExportLocked = true;
        const ctl = S.ctl || { attempts: new Map(), codeProvider: { getCode: async () => await totp.freshCode(account.secret) }, log: (m) => sub2Event('   ' + m), step: () => {} };
        try {
          sub2Event('▶ ' + target + '：复用当前已打开的单账号浏览器导出…');
          if (mode === 'oauth') {
            const tk = (await runCodexOAuthOnPage(S.page, ctl, oauthLib, { email: target })).tokens || {};
            if (tk.access_token || tk.refresh_token) {
              store.saveToken(target, { accessToken: tk.access_token, refreshToken: tk.refresh_token, idToken: tk.id_token || '', source: 'oauth_export' });
            }
            const acc = buildAccountObj(tk, target, true);
            const planInfo = sub2apiConv.planInfoFromTokens(tk);
            const exp = Number((sub2apiConv.decodeJwtPayload(tk.access_token) || {}).exp || 0);
            recordOk(target, acc, planInfo, exp, !!tk.refresh_token, { reusedSlot: 'single' });
            sub2Event('✓ ' + target + '：已生成（复用了当前单账号浏览器）');
            return;
          } else {
            const r = await S.page.evaluate(async () => {
              const res = await fetch('/api/auth/session', { credentials: 'include', headers: { Accept: 'application/json' } });
              return res.ok ? await res.json() : null;
            });
            if (!r || !r.accessToken) throw new Error('单账号浏览器未读取到 accessToken');
            store.saveToken(target, { accessToken: r.accessToken, source: 'web_export' });
            const acc = buildAccountObj(r, target, false);
            const planInfo = sub2apiConv.planInfoFromSession(r);
            const exp = Number((sub2apiConv.decodeJwtPayload(r.accessToken) || {}).exp || 0);
            recordOk(target, acc, planInfo, exp, false, { reusedSlot: 'single' });
            sub2Event('✓ ' + target + '：已生成 Web session（复用了当前单账号浏览器）');
            return;
          }
        } catch (e) {
          sub2Event('   复用单账号浏览器失败（' + String(e.message || e).split('\n')[0].slice(0, 120) + '），改为独立导出…');
        } finally {
          singlePageExportLocked = false;
        }
      }

      // 优先 2b：复用队列里已登录的「待回传」槽位浏览器
      const w = mode === 'oauth' ? workerByEmail(target) : null;
      if (w && w.status === 'ready' && w.page) {
        try {
          sub2Event('▶ ' + target + '：复用槽位' + w.slot + ' 已登录的浏览器做 Codex OAuth 授权…');
          w.status = 'exporting'; w.updatedAt = Date.now();
          const tk = (await runCodexOAuthOnPage(w.page, w.ctl, oauthLib, { email: target })).tokens || {};
          if (tk.access_token || tk.refresh_token) {
            store.saveToken(target, { accessToken: tk.access_token, refreshToken: tk.refresh_token, idToken: tk.id_token || '', source: 'oauth_export' });
          }
          const acc = buildAccountObj(tk, target, true);
          const planInfo = sub2apiConv.planInfoFromTokens(tk);
          const exp = Number((sub2apiConv.decodeJwtPayload(tk.access_token) || {}).exp || 0);
          recordOk(target, acc, planInfo, exp, !!tk.refresh_token, { reusedSlot: w.slot });
          sub2Event('✓ ' + target + '：OAuth 账号已生成（复用了槽位' + w.slot + '）');
          if (w.item) { w.item.status = 'consumed'; w.item.step = 'consumed'; w.item.error = ''; persistQueue(); }
          await closeQueueWorker(w);
          fillQueueSlots(); maybeFinishQueue();
          return;
        } catch (e) {
          sub2Event('   复用槽位失败（' + String(e.message || e).split('\n')[0].slice(0, 120) + '），改为独立登录导出…');
          try { w.status = 'ready'; w.updatedAt = Date.now(); } catch {}
        }
      }

      if (!account.password || !account.secret) return recordFail(target, '缺少密码或 2FA 密钥，无法重新登录授权');

      // 优先 3：独立授权（纯协议 or 无痕 Chrome）
      let lastErr = '';
      for (let attempt = 1; attempt <= 2; attempt++) {
        if (EXPORT.cancel) return;
        const ctl = { attempts: new Map(), cancelled: false, failFastOnMissingMailCred: true, codeProvider: { getCode: async () => await totp.freshCode(account.secret) }, log: (m) => sub2Event('   ' + m), step: () => {} };
        EXPORT_CTLS.add(ctl);
        try {
          let acc, planInfo, exp = 0, hasRefresh = false;
          if (mode === 'oauth' && engine === 'protocol') {
            sub2Event('▶ ' + target + '：纯协议 Codex OAuth 授权（第 ' + attempt + ' 次）…');
            const pr = await protocolLib.protocolOAuthCodex({
              email: target, password: account.password, totpSecret: account.secret,
              mailCreds: mailCredForProtocol(target),
              proxy, timeoutSec: st.protocolTimeoutSec, pythonPath: st.protocolPython,
              onLog: (m) => sub2Event('   [纯协议] ' + m), onSpawn: trackProc,
            });
            if (pr && pr.mail_refresh_token) saveRotatedMailToken(target, pr.mail_refresh_token);
            if (EXPORT.cancel) return;
            if (!pr.ok || !pr.tokens || !pr.tokens.access_token) throw new Error(pr.message || '纯协议 OAuth 失败');
            const tk = pr.tokens;
            store.saveToken(target, { accessToken: tk.access_token, refreshToken: tk.refresh_token, idToken: tk.id_token || '', planType: tk.plan_type || '', source: 'protocol_oauth' });
            acc = buildAccountObj(tk, target, true);
            planInfo = sub2apiConv.planInfoFromTokens(tk);
            exp = Number((sub2apiConv.decodeJwtPayload(tk.access_token) || {}).exp || 0);
            hasRefresh = !!tk.refresh_token;
          } else if (mode === 'oauth') {
            sub2Event('▶ ' + target + '：Codex OAuth 授权（第 ' + attempt + ' 次）…');
            const r = await captureCodexOAuth({ email: target, password: account.password, secret: account.secret }, ctl, oauthLib);
            if (EXPORT.cancel) return;
            const tk = r.tokens || {};
            if (tk.access_token || tk.refresh_token) {
              store.saveToken(target, { accessToken: tk.access_token, refreshToken: tk.refresh_token, idToken: tk.id_token || '', source: 'oauth_export' });
            }
            acc = buildAccountObj(tk, target, true);
            planInfo = sub2apiConv.planInfoFromTokens(tk);
            exp = Number((sub2apiConv.decodeJwtPayload(tk.access_token) || {}).exp || 0);
            hasRefresh = !!tk.refresh_token;
          } else {
            sub2Event('▶ ' + target + '：登录并读取 Web session（第 ' + attempt + ' 次）…');
            const r = await captureWebSession({ email: target, password: account.password, secret: account.secret }, ctl);
            if (EXPORT.cancel) return;
            const sess = r.session || {};
            acc = buildAccountObj(sess, target, false);
            planInfo = sub2apiConv.planInfoFromSession(sess);
            exp = Number((sub2apiConv.decodeJwtPayload(sess.accessToken) || {}).exp || 0);
            if (!exp || exp <= nowSec()) throw new Error('拿到的 accessToken 已过期或没有 exp');
          }
          recordOk(target, acc, planInfo, exp, hasRefresh);
          sub2Event('✓ ' + target + '：账号已生成（格式 ' + format + '，计划 ' + (planInfo.planType || '未知') + '，refresh_token=' + (hasRefresh ? '有' : '无') + '）');
          lastErr = '';
          break;
        } catch (e) {
          if (EXPORT.cancel || (e && e.cancelled)) return;
          lastErr = String(e && e.message || e);
          sub2Event('   第 ' + attempt + ' 次失败：' + lastErr.split('\n')[0].slice(0, 200));
          await sleep(800);
        } finally {
          EXPORT_CTLS.delete(ctl);
        }
      }
      if (lastErr && !EXPORT.cancel) return recordFail(target, lastErr);
      sub2Event('进度：' + EXPORT.done + ' / ' + EXPORT.total + '（成功 ' + EXPORT.succeeded + '，失败 ' + EXPORT.failed + '）');
    };
    next();
  });

  let fileName = '';
  if (accountsOut.length) {
    if (split) {
      const files = [];
      const used = new Set();
      for (const s of successes) {
        let name = writeExportFile([s.account], mode, s.email, format);
        let n = 1;
        while (used.has(name)) { n++; name = name.replace(/(\.json)$/, '-' + n + '$1'); }
        used.add(name); files.push(name);
      }
      EXPORT.files = files;
      fileName = files[0] || '';
      EXPORT.file = fileName;
      sub2Event('已生成 ' + files.length + ' 个文件（每个账号单独一个）：' + files.join(', '));
    } else {
      const firstEmail = (accountsOut[0].credentials && accountsOut[0].credentials.email) || accountsOut[0].email || emails[0];
      const single = emails.length === 1 ? firstEmail : '';
      fileName = writeExportFile(accountsOut, mode, single, format);
      EXPORT.files = [fileName];
      EXPORT.file = fileName;
      sub2Event('已生成文件：' + fileName + '（' + accountsOut.length + ' 个账号）');
    }
  } else {
    sub2Event(EXPORT.cancel ? '导出已停止，未生成文件' : '没有成功生成任何账号');
  }
  EXPORT.running = false; EXPORT.finishedAt = Date.now(); EXPORT.active = 0;
  S.sub2ExportBusy = false;
  sub2Event('导出结束：成功 ' + EXPORT.succeeded + '，失败 ' + EXPORT.failed);
}


// ---------------- 内嵌浏览器画面（截图 + 手动输入转发） ----------------

function activePage(slot) {
  const s = String(slot || '').trim();
  if (s.startsWith('rb')) {
    const rw = REBIND_Q.workers.find((x) => x.slot === s);
    return rw ? (rw.page || (rw.ctl && rw.ctl.page) || null) : null;
  }
  const n = Number(slot);
  if (n > 0) {
    const w = workerBySlot(n);
    return w ? (w.page || (w.ctl && w.ctl.page) || null) : null;
  }
  if (S.page) return S.page;
  if (S.ctl && S.ctl.page) return S.ctl.page;
  const w = Q.workers.find((x) => x.page || (x.ctl && x.ctl.page));
  if (w) return w.page || (w.ctl && w.ctl.page);
  const rw = REBIND_Q.workers.find((x) => x.page || (x.ctl && x.ctl.page));
  return rw ? (rw.page || (rw.ctl && rw.ctl.page)) : null;
}

async function captureBrowserFrame(slot) {
  const pg = activePage(slot);
  if (!pg) return null;
  const s = String(slot || '').trim();
  const key = s.startsWith('rb') ? 'slot:' + s : (Number(slot) > 0 ? 'slot:' + Number(slot) : 'main');
  const ent = frameCache.get(key) || {};
  if (ent.buf && Date.now() - (ent.at || 0) < 450) return ent.buf;
  if (ent.promise) return await ent.promise;
  const promise = (async () => {
    try {
      const buf = await pg.screenshot({ type: 'jpeg', quality: 72, timeout: 8000 });
      frameCache.set(key, { buf, at: Date.now(), promise: null });
      return buf;
    } catch {
      return ent.buf || null;
    }
  })();
  frameCache.set(key, { buf: ent.buf || null, at: ent.at || 0, promise });
  try {
    return await promise;
  } finally {
    const cur = frameCache.get(key);
    if (cur && cur.promise === promise) cur.promise = null;
  }
}

async function handleBrowserFrame(req, res, u) {
  const buf = await captureBrowserFrame(u && u.query ? u.query.slot : '');
  if (!buf) { res.writeHead(204); res.end(); return; }
  res.writeHead(200, {
    'Content-Type': 'image/jpeg',
    'Content-Length': buf.length,
    'Cache-Control': 'no-store',
  });
  res.end(buf);
}

async function handleBrowserInput(req, res, kind) {
  const b = await readBody(req);
  const pg = activePage(b.slot);
  if (!pg) return json(res, 409, { error: '当前没有打开着的浏览器页面' });
  try {
    if (kind === 'click') {
      const x = Number(b.x), y = Number(b.y);
      if (!Number.isFinite(x) || !Number.isFinite(y) || x < 0 || y < 0) return json(res, 400, { error: '点击坐标无效' });
      const clickCount = b.clickCount === 2 ? 2 : 1;
      await pg.mouse.click(x, y, { clickCount });
      return json(res, 200, { ok: true });
    }
    if (kind === 'wheel') {
      const x = Number(b.x), y = Number(b.y), deltaY = Number(b.deltaY);
      if (Number.isFinite(x) && Number.isFinite(y)) await pg.mouse.move(x, y);
      if (Number.isFinite(deltaY) && deltaY !== 0) await pg.mouse.wheel(0, deltaY);
      return json(res, 200, { ok: true });
    }
    if (kind === 'type') {
      const text = String(b.text || '');
      if (!text) return json(res, 400, { error: '没有要输入的文字' });
      await pg.keyboard.insertText(text);
      return json(res, 200, { ok: true });
    }
    if (kind === 'key') {
      const key = String(b.key || '');
      if (!key) return json(res, 400, { error: '缺少按键名' });
      await pg.keyboard.press(key);
      return json(res, 200, { ok: true });
    }
    return json(res, 400, { error: '未知操作' });
  } catch (e) {
    return json(res, 500, { error: String(e && e.message || e) });
  }
}

async function handleCancel(req, res) {
  const q = queueObj();
  const wasExporting = !!S.sub2ExportBusy;
  const wasCodex = !!S.codexBusy;
  if (wasExporting) EXPORT.cancel = true;
  if (ALIVE.running) ALIVE.cancel = true;
  S.codexRunId++;
  S.codexBusy = false;
  if (S.ctl) S.ctl.cancelled = true;
  if (S.steps && S.steps.codex === 'active') S.steps.codex = 'pending';
  killAllProcs();
  if (q.running) { q.stopRequested = true; q.running = false; persistQueue(); }
  for (const w of [...Q.workers]) {
    if (w.ctl) w.ctl.cancelled = true;
    const it = w.item;
    if (it) {
      if (it.status === 'running') { it.status = 'pending'; it.step = ''; it.error = ''; }
      else if (it.status === 'waiting' || it.status === 'exporting' || it.status === 'codex') { it.status = 'expired'; it.step = 'expired'; it.error = ''; }
      it.slot = 0;
      it.deadline = 0;
    }
    if (w.engine === 'protocol') {
      Q.workers = Q.workers.filter((x) => x !== w);
    } else {
      await closeQueueWorker(w);
    }
  }
  persistQueue();
  const wasRebindBatch = rebindBatchBusy();
  if (wasRebindBatch) {
    REBIND_Q.stopRequested = true;
    REBIND_Q.running = false;
    for (const rw of [...REBIND_Q.workers]) {
      if (rw.ctl) rw.ctl.cancelled = true;
      if (rw.item && rw.item.status === 'running') { rw.item.status = 'pending'; rw.item.stage = ''; rw.item.slot = ''; }
      if (rw.protoStateFile) unlinkQuiet(rw.protoStateFile);
      await closeRebindBatchWorker(rw);
    }
  }
  const wasRebind = S.phase === 'rebind_running' || S.phase === 'rebind_code';
  S.phase = 'cancelled';
  if (wasRebind) {
    S.rebind.stage = 'idle';
    S.rebind.message = '';
    S.rebind.error = '';
    S._rebindMailCreds = null;
    S._rebindSentAtSec = 0;
    unlinkQuiet(S._rebindProtoStateFile);
    S._rebindProtoStateFile = '';
  }
  pushLog('已取消，已释放任务状态并清理浏览器。' + (wasCodex ? 'Codex 回传已中断，可立即操作其他功能。' : wasExporting ? '正在进行的 sub2api 导出会被中断（已导出的文件保留）。' : wasRebindBatch ? '已停止批量换绑邮箱队列。' : wasRebind ? '已取消当前邮箱换绑会话。' : '已改好的 2FA 不受影响，可稍后在「sub2api 导出」重新登录导出。'));
  await cleanupBrowser();
  json(res, 200, { ok: true });
}

/** 内嵌浏览器工具栏：后退 / 前进 / 刷新（相当于正常浏览器窗口上的按钮）。 */
async function handleBrowserNav(req, res) {
  const b = await readBody(req);
  const pg = activePage(b.slot);
  if (!pg) return json(res, 409, { error: '当前没有打开着的浏览器页面' });
  const action = String(b.action || '');
  try {
    if (action === 'back') await pg.goBack({ waitUntil: 'domcontentloaded', timeout: 15000 }).catch(() => {});
    else if (action === 'forward') await pg.goForward({ waitUntil: 'domcontentloaded', timeout: 15000 }).catch(() => {});
    else if (action === 'reload') await pg.reload({ waitUntil: 'domcontentloaded', timeout: 20000 }).catch(() => {});
    else return json(res, 400, { error: '未知操作：' + action });
    return json(res, 200, { ok: true, url: (() => { try { return pg.url(); } catch { return ''; } })() });
  } catch (e) {
    return json(res, 500, { error: String(e && e.message || e) });
  }
}

// ---------------- 换绑邮箱（无痕 Chrome + 可选自动接码） ----------------

function isValidEmail(v) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(v || '').trim());
}

/** 校验通过后的统一收尾（无痕 Chrome 或纯协议）：迁移仓库、可选顺带改 2FA、写历史。 */
async function completeRebindAfterVerify(oldEmail, newEmail, protoResult = null) {
  const engine = S.rebind.engine || 'chrome';
  try {
    store.renameEmail(oldEmail, newEmail, { password: S.creds.password, secret: S.creds.secret || undefined, engine });
    pushLog('已更新本地仓库：' + oldEmail + ' → ' + newEmail);
  } catch (e) {
    pushLog('[warn] 更新本地仓库失败：' + e.message);
  }
  S.creds.email = newEmail;
  S.email = newEmail;

  let changed2fa = false;
  let newSecret = '';
  if (protoResult) {
    if (protoResult.changed2fa && protoResult.new_secret) {
      newSecret = totp.normalizeSecret(protoResult.new_secret);
      changed2fa = true;
      store.addOrUpdate({ email: newEmail, password: S.creds.password, secret: newSecret });
      store.clearPendingEnroll();
      try { store.markTwofaChanged(newEmail); } catch {}
      S.newSecret = newSecret;
      S.otpauth = store.buildOtpauth(newEmail, newSecret);
      S.rebind.newSecret = newSecret;
      S.rebind.error = '';
      S.rebind.message = '纯协议换绑邮箱并更换 2FA 全部完成：' + oldEmail + ' → ' + newEmail;
    } else {
      S.rebind.error = protoResult.warn || '';
      S.rebind.message = '纯协议换绑成功：' + oldEmail + ' → ' + newEmail;
    }
    if (protoResult.access_token || protoResult.session_token) {
      store.saveToken(newEmail, {
        accessToken: protoResult.access_token || '',
        sessionToken: protoResult.session_token || '',
        source: 'protocol_rebind',
      });
    }
    S.rebind.stage = 'done';
    S.rebind.completedAt = Date.now();
    S.phase = 'rebind_done';
    unlinkQuiet(S._rebindProtoStateFile);
    S._rebindProtoStateFile = '';
    pushLog(S.rebind.message + (S.rebind.error ? '（' + S.rebind.error + '）' : ' ✅'));
  } else if (S.rebind.alsoChange2fa) {
    S.rebind.stage = 'rotating_2fa';
    S.rebind.message = '邮箱已换绑成功，正在紧接着更换 2FA 并退出其他会话…';
    try {
      newSecret = await rotateTotpAndLogoutOnPage(S.page, S.creds, S.ctl);
      changed2fa = true;
      S.newSecret = newSecret;
      S.otpauth = store.buildOtpauth(newEmail, newSecret);
      S.rebind.newSecret = newSecret;
      S.rebind.stage = 'done';
      S.rebind.completedAt = Date.now();
      S.rebind.error = '';
      S.rebind.message = '换绑邮箱并更换 2FA 全部完成：' + oldEmail + ' → ' + newEmail;
      S.phase = 'ready';
      armSingleDeadline();
      pushLog('邮箱换绑 + 2FA 更换全部完成 ✅ 浏览器保留 ' + store.loadSettings().keepAliveMinutes + ' 分钟倒计时。');
    } catch (e) {
      S.rebind.stage = 'done';
      S.rebind.completedAt = Date.now();
      S.rebind.error = '邮箱已换绑成功并保存到仓库，但顺带改 2FA 失败：' + e.message;
      S.rebind.message = '换绑成功：' + oldEmail + ' → ' + newEmail;
      S.phase = 'rebind_done';
      armSingleDeadline();
      pushLog('邮箱已换绑成功，但顺带改 2FA 失败：' + e.message);
    }
  } else {
    S.rebind.stage = 'done';
    S.rebind.completedAt = Date.now();
    S.rebind.error = '';
    S.rebind.message = '换绑成功：' + oldEmail + ' → ' + newEmail;
    S.phase = 'rebind_done';
    armSingleDeadline();
    pushLog('邮箱换绑完成 ✅ ' + oldEmail + ' → ' + newEmail);
  }

  if (S._rebindMailCreds && S._rebindMailCreds.clientId && S._rebindMailCreds.refreshToken) {
    try {
      store.saveMailCred(newEmail, {
        clientId: S._rebindMailCreds.clientId,
        refreshToken: S._rebindMailCreds.refreshToken,
        mailPassword: S._rebindMailCreds.mailPassword || '',
        mailServer: S.rebind.mailServer || mailOtp.DEFAULT_MAIL_SERVER,
      });
      pushLog('已保存新邮箱收件凭证到本机（登录触发邮箱验证时可自动接码）');
    } catch (e) {
      pushLog('[warn] 保存新邮箱收件凭证失败：' + e.message);
    }
  }
  S._rebindMailCreds = null;
  try {
    store.appendRebindHistory({ oldEmail, newEmail, changed2fa, newSecretPresent: !!newSecret, engine });
  } catch {}

  return { ok: true, oldEmail, newEmail, changed2fa, newSecret, error: S.rebind.error || '' };
}

function singleRebindSessionAlive() {
  if (S.rebind.engine === 'protocol') {
    return !!(S._rebindProtoStateFile && fs.existsSync(S._rebindProtoStateFile));
  }
  return !!(S.page && browserAlive(S.browser));
}

async function runSingleRebindVerifyCore(code) {
  const st = store.loadSettings();
  if (S.rebind.engine === 'protocol') {
    const proxy = protocolLib.resolveProxy(st, 0);
    const r = await protocolLib.protocolRebindVerify({
      stateFile: S._rebindProtoStateFile,
      code,
      proxy,
      timeoutSec: st.protocolTimeoutSec,
      alsoChange2fa: !!S.rebind.alsoChange2fa,
      logoutAll: true,
      pythonPath: st.protocolPython,
      onLog: (m) => pushLog('[纯协议] ' + m),
      onPendingSecret: (sec) => {
        store.savePendingEnroll({ email: S.rebind.newEmail, secret: sec, mode: 'protocol', createdAt: new Date().toISOString() });
      },
      onSpawn: trackProc,
    });
    if (!r.ok) throw new Error(r.message || '纯协议验证码校验失败');
    return r;
  }
  await verifyEmailRebind(S.page, S.rebind.newEmail, code, S.ctl);
  return null;
}

/** 自动轮询新邮箱验证码并尝试提交校验；失败时回退到等待手动输入态（保留会话）。 */
async function autoPollAndVerifyRebind({ maxWaitSec = 180, pollSec = 5 } = {}) {
  const creds = S._rebindMailCreds;
  const oldEmail = S.rebind.oldEmail;
  const newEmail = S.rebind.newEmail;
  const mailServer = S.rebind.mailServer || mailOtp.DEFAULT_MAIL_SERVER;
  if (!creds || !creds.clientId || !creds.refreshToken) {
    S.phase = 'rebind_code';
    S.rebind.stage = 'awaiting_code';
    S.rebind.error = '缺少新邮箱接码凭证（clientId + refreshToken）';
    armSingleDeadline();
    return { ok: false, error: S.rebind.error };
  }

  S.phase = 'rebind_running';
  S.rebind.stage = 'polling_mail';
  S.rebind.error = '';
  S.rebind.mailPollAttempt = 0;
  S.rebind.message = '验证码已发送到 ' + newEmail + '，正在自动拉取邮件验证码…';

  const result = await mailOtp.waitForMailCode({
    email: newEmail,
    clientId: creds.clientId,
    refreshToken: creds.refreshToken,
    mailServer,
    maxWaitSec,
    pollSec,
    sinceTs: S._rebindSentAtSec ? (S._rebindSentAtSec - 30) : 0,
    log: (m) => pushLog(m),
    onAttempt: (n) => {
      S.rebind.mailPollAttempt = n;
      S.rebind.message = `正在自动拉取 ${newEmail} 验证码（第 ${n} 次）…`;
    },
    shouldStop: () => S.phase === 'cancelled' || !singleRebindSessionAlive(),
  });
  if (result.refreshToken) creds.refreshToken = result.refreshToken;

  if (S.phase === 'cancelled' || !singleRebindSessionAlive()) {
    return { ok: false, error: '已取消换绑会话' };
  }
  if (!result.code) {
    S.phase = 'rebind_code';
    S.rebind.stage = 'awaiting_code';
    S.rebind.error = result.error || '自动拉取验证码未成功';
    S.rebind.message = '自动取码未完成，可点「自动拉取验证码」重试，或手动输入收到的验证码。';
    armSingleDeadline();
    pushLog('自动取码未成功：' + S.rebind.error);
    return { ok: false, error: S.rebind.error };
  }

  S.rebind.stage = 'verifying';
  S.rebind.message = '已自动获取验证码，正在提交校验…';
  let protoResult = null;
  try {
    protoResult = await runSingleRebindVerifyCore(result.code);
  } catch (e) {
    S.phase = 'rebind_code';
    S.rebind.stage = 'awaiting_code';
    S.rebind.error = '自动获取验证码校验未通过：' + e.message;
    S.rebind.message = '可点击「自动拉取验证码」重试，或手动输入新验证码。';
    armSingleDeadline();
    pushLog('自动验证码校验失败：' + e.message);
    return { ok: false, error: S.rebind.error };
  }

  return await completeRebindAfterVerify(oldEmail, newEmail, protoResult);
}

async function handleRebindBegin(req, res) {
  const b = await readBody(req);
  const engine = normEngine(b.engine);
  const email = String(b.email || '').trim();
  const password = String(b.password || '');
  const oldSecret = String(b.oldSecret || '').trim();
  const rawNewMail = String(b.newEmail || '').trim();
  const alsoChange2fa = !!b.alsoChange2fa;
  const mailServer = String(b.mailServer || '').trim() || mailOtp.DEFAULT_MAIL_SERVER;

  const st = store.loadSettings();
  const useSite = b.useTwofaSite !== undefined ? !!b.useTwofaSite : true;
  const twofaSiteUrl = String(b.twofaSiteUrl || '').trim() || (useSite ? st.twofaSiteUrl : '');
  const siteEmail = String(b.siteEmail || '').trim() || (useSite ? st.siteEmail : '');
  const sitePassword = String(b.sitePassword || '') || (useSite ? st.sitePassword : '');

  if (!email || !isValidEmail(email) || !password) {
    return json(res, 400, { error: '请填写有效的旧邮箱和密码' });
  }

  const parsedNew = mailOtp.parseNewMailInput(rawNewMail);
  if (!parsedNew) {
    return json(res, 400, { error: '新邮箱格式不正确：可填单个邮箱，或 邮箱----clientId----refreshToken / 邮箱----密码----clientId----refreshToken' });
  }
  const newEmail = parsedNew.email;
  if (newEmail === email.toLowerCase()) {
    return json(res, 400, { error: '新邮箱不能与旧邮箱相同' });
  }

  const explicitClientId = String(b.newMailClientId || '').trim();
  const explicitRefreshToken = String(b.newMailRefreshToken || '').trim();
  const explicitMailPassword = String(b.newMailPassword || '').trim();
  const finalClientId = parsedNew.clientId || explicitClientId;
  const finalRefreshToken = parsedNew.refreshToken || explicitRefreshToken;
  const finalMailPassword = parsedNew.mailPassword || explicitMailPassword;

  let mailCreds = null;
  if (finalClientId || finalRefreshToken) {
    if (!mailOtp.GUID_RE.test(finalClientId)) {
      return json(res, 400, { error: '接码 clientId 格式不正确（应为 GUID）' });
    }
    if (finalRefreshToken.length < 20) {
      return json(res, 400, { error: '接码 refreshToken 缺失或过短' });
    }
    mailCreds = { email: newEmail, mailPassword: finalMailPassword, clientId: finalClientId, refreshToken: finalRefreshToken };
  }

  const oldSecretNorm = oldSecret ? totp.normalizeSecret(oldSecret) : '';
  if (engine === 'protocol' && !oldSecretNorm) {
    return json(res, 400, { error: '纯协议换绑必须填写当前 2FA 密钥（不支持从 2FA 网站读取）。' });
  }
  if (!oldSecretNorm && !twofaSiteUrl) {
    return json(res, 400, { error: '请填写当前的 2FA 密钥，或先在设置中配置 2FA 网站地址' });
  }
  if (oldSecretNorm) {
    try { totp.generate(oldSecretNorm); } catch (e) { return json(res, 400, { error: '当前 2FA 密钥无效：' + e.message }); }
  }

  if (['phase1', 'codex', 'rebind_running', 'rebind_code'].includes(S.phase) || rebindBatchBusy()) {
    return json(res, 409, { error: '当前已有任务或换绑会话在进行，请先完成或取消。' });
  }
  if (queueRunning()) return json(res, 409, { error: '队列正在执行，请等它结束或先停止。' });
  if (S.sub2ExportBusy) return json(res, 409, { error: '正在导出 sub2api JSON，请稍候。' });
  if (Q.workers.length) return json(res, 409, { error: '队列还有 ' + Q.workers.length + ' 个活跃槽位，请先释放后再换绑邮箱。' });

  await resetAll();
  try { store.addOrUpdate({ email, password, secret: oldSecretNorm || undefined }); } catch {}

  S.id = 'r' + Date.now().toString(36);
  S.engine = engine;
  S.phase = 'rebind_running';
  S.email = email;
  S.newSecret = '';
  S.otpauth = '';
  S.error = '';
  S.startedAt = Date.now();
  S.logs = [];
  S.creds = { email, password, secret: oldSecretNorm, twofaSiteUrl, siteEmail, sitePassword };
  S._rebindMailCreds = mailCreds;
  S._rebindSentAtSec = 0;
  S._rebindProtoStateFile = engine === 'protocol' ? protoStatePath(S.id) : '';
  S.rebind = {
    stage: 'login',
    engine,
    oldEmail: email,
    newEmail,
    alsoChange2fa,
    autoMail: !!mailCreds,
    mailPollAttempt: 0,
    mailServer,
    message: engine === 'protocol' ? '正在通过纯协议登录并发送验证码…' : '正在用无痕 Chrome 登录旧账号…',
    error: '',
    newSecret: '',
    startedAt: Date.now(),
    completedAt: 0,
  };
  S.ctl = {
    attempts: new Map(),
    codeProvider: null,
    browser: null,
    log: (m) => pushLog(m),
    step: (name, v) => {
      if (S.steps[name] !== undefined) S.steps[name] = v;
      if (v === 'active' && ['login', 'checking', 'sending', 'security', 'mfa', 'save', 'logoutother'].includes(name)) {
        if (['security', 'mfa', 'save', 'logoutother'].includes(name)) {
          S.rebind.stage = 'rotating_2fa';
          S.rebind.message = '邮箱已换绑，正在更换 2FA 并退出其他会话…';
        } else {
          S.rebind.stage = name;
          S.rebind.message = name === 'login' ? '正在用无痕 Chrome 登录旧账号…'
            : name === 'checking' ? '正在检查账号换绑资格…'
            : '正在向新邮箱发送验证码…';
        }
      }
      if (name === 'sending' && v === 'active') S._rebindSentAtSec = Date.now() / 1000;
      pushLog('STEP ' + name + ' -> ' + v);
    },
  };

  pushLog(`开始换绑邮箱（${engine === 'protocol' ? '纯协议' : '无痕 Chrome'}）：${email} → ${newEmail}` +
    (mailCreds ? '（自动接码模式）' : '（手动填码模式）') +
    (alsoChange2fa ? '（完成后紧接着更换 2FA 并退出其他会话）' : ''));

  (async () => {
    try {
      if (engine === 'protocol') {
        const proxy = protocolLib.resolveProxy(st, 0);
        pushLog('[纯协议] 出站代理：' + protocolLib.redactProxy(proxy));
        S._rebindSentAtSec = Date.now() / 1000;
        const r = await protocolLib.protocolRebindBegin({
          oldEmail: email,
          password,
          totpSecret: oldSecretNorm,
          newEmail,
          proxy,
          timeoutSec: st.protocolTimeoutSec,
          stateFile: S._rebindProtoStateFile,
          mailCreds: mailCredForProtocol(email),
          pythonPath: st.protocolPython,
          onLog: (m) => pushLog('[纯协议] ' + m),
          onSpawn: trackProc,
        });
        if (r && r.mail_refresh_token) saveRotatedMailToken(email, r.mail_refresh_token);
        if (!r.ok) throw new Error(r.message || '纯协议换绑启动失败');
        if (S.phase === 'cancelled') { unlinkQuiet(S._rebindProtoStateFile); S._rebindProtoStateFile = ''; return; }
      } else {
        const r = await beginEmailRebind(S.creds, newEmail, S.ctl);
        S.browser = r.browser; S.context = r.context; S.page = r.page;
        if (!S._rebindSentAtSec) S._rebindSentAtSec = Date.now() / 1000;
      }

      if (S._rebindMailCreds) {
        pushLog('已识别新邮箱自动接码凭证，开始自动轮询验证码…');
        await autoPollAndVerifyRebind({ maxWaitSec: 180, pollSec: 5 });
      } else {
        S.phase = 'rebind_code';
        S.rebind.stage = 'awaiting_code';
        S.rebind.message = '验证码已发送到 ' + newEmail + '，请查收并填写验证码';
        S.rebind.error = '';
        armSingleDeadline();
        pushLog('等待输入新邮箱验证码（保留 ' + store.loadSettings().keepAliveMinutes + ' 分钟倒计时）。');
      }
    } catch (e) {
      if (engine !== 'protocol') retainBrowser(e);
      if (S.phase !== 'cancelled') {
        S.error = e.message;
        S.phase = 'error';
        S.rebind.stage = 'error';
        S.rebind.error = e.message;
        pushLog('换绑邮箱出错：' + e.message);
        if (engine !== 'protocol' && browserIsOpen()) {
          pushLog('浏览器保持打开（停在出错页面）—— 如弹出 Cloudflare 验证可直接在右侧画面点击；结束后点「取消并关闭浏览器」。');
        }
      }
    }
  })();

  json(res, 200, { ok: true, id: S.id, engine, oldEmail: email, newEmail, autoMail: !!mailCreds });
}

async function handleRebindResend(req, res) {
  if (S.phase !== 'rebind_code' || !singleRebindSessionAlive()) {
    return json(res, 409, { error: '当前没有处于等待验证码状态的换绑会话，请先登录并发送验证码。' });
  }
  try {
    S._rebindSentAtSec = Date.now() / 1000;
    if (S.rebind.engine === 'protocol') {
      const st = store.loadSettings();
      const r = await protocolLib.protocolRebindResend({
        stateFile: S._rebindProtoStateFile,
        proxy: protocolLib.resolveProxy(st, 0),
        timeoutSec: st.protocolTimeoutSec,
        pythonPath: st.protocolPython,
        onLog: (m) => pushLog('[纯协议] ' + m),
        onSpawn: trackProc,
      });
      if (!r.ok) throw new Error(r.message || '重发验证码失败');
    } else {
      await resendEmailRebind(S.page, S.rebind.newEmail, S.ctl);
    }
    S.rebind.error = '';
    S.rebind.message = '已重新发送验证码到 ' + S.rebind.newEmail + '，请查收最新邮件。';
    armSingleDeadline();
    json(res, 200, { ok: true, newEmail: S.rebind.newEmail });
  } catch (e) {
    S.rebind.error = e.message;
    pushLog('重发验证码失败：' + e.message);
    json(res, 500, { error: e.message });
  }
}

async function handleRebindPollMail(req, res) {
  const b = await readBody(req);
  if (S.phase !== 'rebind_code' || !singleRebindSessionAlive()) {
    return json(res, 409, { error: '当前没有处于等待验证码状态的换绑会话。' });
  }
  const clientId = String(b.newMailClientId || '').trim();
  const refreshToken = String(b.newMailRefreshToken || '').trim();
  const mailServer = String(b.mailServer || '').trim();
  if (clientId && refreshToken) {
    if (!mailOtp.GUID_RE.test(clientId)) return json(res, 400, { error: '接码 clientId 格式不正确（应为 GUID）' });
    if (refreshToken.length < 20) return json(res, 400, { error: '接码 refreshToken 缺失或过短' });
    S._rebindMailCreds = { email: S.rebind.newEmail, mailPassword: '', clientId, refreshToken };
    S.rebind.autoMail = true;
  }
  if (mailServer) S.rebind.mailServer = mailServer;
  if (!S._rebindMailCreds) {
    return json(res, 400, { error: '未提供新邮箱接码凭证（clientId + refreshToken）' });
  }
  const out = await autoPollAndVerifyRebind({ maxWaitSec: 60, pollSec: 4 });
  if (!out.ok) return json(res, 400, out);
  json(res, 200, out);
}

async function handleRebindVerify(req, res) {
  const b = await readBody(req);
  if (S.phase !== 'rebind_code' || !singleRebindSessionAlive()) {
    return json(res, 409, { error: '当前没有处于等待验证码状态的换绑会话。' });
  }
  const cleanCode = String(b.code || '').replace(/\s+/g, '');
  if (!/^[0-9A-Za-z]{4,12}$/.test(cleanCode)) {
    return json(res, 400, { error: '验证码格式不正确，请输入 4–12 位数字或字母。' });
  }

  const oldEmail = S.rebind.oldEmail;
  const newEmail = S.rebind.newEmail;
  S.phase = 'rebind_running';
  S.rebind.stage = 'verifying';
  S.rebind.error = '';
  S.rebind.message = '正在校验验证码并完成换绑…';

  let protoResult = null;
  try {
    protoResult = await runSingleRebindVerifyCore(cleanCode);
  } catch (e) {
    // 校验失败（如输错/过期）保留 rebind_code 状态，方便用户重填或重发，无需重登
    S.phase = 'rebind_code';
    S.rebind.stage = 'awaiting_code';
    S.rebind.error = e.message;
    S.rebind.message = '验证码校验未通过，可重新输入、点击「自动拉取验证码」或「重发验证码」。';
    pushLog('换绑验证码校验失败：' + e.message);
    return json(res, 400, { error: e.message });
  }

  const out = await completeRebindAfterVerify(oldEmail, newEmail, protoResult);
  json(res, 200, out);
}

// ---------------- 批量换绑邮箱并发池（无痕 Chrome + 自动接码） ----------------

const REBIND_BATCH_ID = () => 'rb' + Math.random().toString(36).slice(2, 10);

let RB_PROTO_PROXY_SEQ = 0;

function freeRebindBatchSlot() {
  const maxAllowed = REBIND_Q.engine === 'protocol' ? 20 : 5;
  const lim = Math.min(maxAllowed, Math.max(1, parseInt(REBIND_Q.concurrency, 10) || 2));
  for (let i = 1; i <= lim; i++) {
    const slot = 'rb' + i;
    if (!REBIND_Q.workers.some((w) => w.slot === slot)) return slot;
  }
  return '';
}

async function closeRebindBatchWorker(w) {
  try { if (w.browser) await w.browser.close(); } catch {}
  try { if (w.ctl && w.ctl.browser && w.ctl.browser !== w.browser) await w.ctl.browser.close(); } catch {}
  if (w.protoStateFile) unlinkQuiet(w.protoStateFile);
  REBIND_Q.workers = REBIND_Q.workers.filter((x) => x !== w);
  frameCache.delete('slot:' + w.slot);
  if (w.item && w.item.slot === w.slot) w.item.slot = '';
}

function maybeFinishRebindBatch() {
  if (!REBIND_Q.running) return;
  const hasPending = REBIND_Q.items.some((x) => x.status === 'pending');
  if (REBIND_Q.workers.length === 0 && (!hasPending || REBIND_Q.stopRequested)) {
    REBIND_Q.running = false;
    REBIND_Q.stopRequested = false;
    if (S.phase === 'queue') S.phase = 'idle';
    const done = REBIND_Q.items.filter((x) => x.status === 'done').length;
    const failed = REBIND_Q.items.filter((x) => x.status === 'failed').length;
    pushLog(`批量换绑邮箱结束：成功 ${done}，失败 ${failed}`);
  }
}

function fillRebindBatchSlots() {
  if (!REBIND_Q.running || REBIND_Q.stopRequested) return maybeFinishRebindBatch();
  while (REBIND_Q.workers.length < REBIND_Q.concurrency) {
    const next = REBIND_Q.items.find((x) => x.status === 'pending');
    if (!next) break;
    const slot = freeRebindBatchSlot();
    if (!slot) break;
    startRebindBatchWorker(next, slot);
  }
  maybeFinishRebindBatch();
}

function startRebindBatchWorker(item, slot) {
  const st = store.loadSettings();
  const engine = REBIND_Q.engine || 'chrome';
  item.status = 'running';
  item.stage = engine === 'protocol' ? '纯协议启动' : '启动浏览器';
  item.error = '';
  item.warn = '';
  item.engine = engine;
  item.slot = slot;

  const creds = {
    email: item.email,
    password: item.password,
    secret: item.secret || '',
    twofaSiteUrl: st.twofaSiteUrl || '',
    siteEmail: st.siteEmail || '',
    sitePassword: st.sitePassword || '',
  };

  const w = {
    slot,
    itemId: item.id,
    item,
    engine,
    email: item.email,
    newEmail: item.newEmail,
    status: 'running',
    stage: item.stage,
    browser: null,
    context: null,
    page: null,
    ctl: null,
    protoStateFile: engine === 'protocol' ? protoStatePath(item.id + '_' + Date.now().toString(36)) : '',
  };
  let sentAtSec = 0;
  w.ctl = {
    attempts: new Map(),
    codeProvider: null,
    browser: null,
    context: null,
    page: null,
    log: (m) => pushLog(`[换绑${slot}] ${m}`),
    step: (name, v) => {
      if (v === 'active') {
        const label = name === 'login' ? '登录中'
          : name === 'checking' ? '查资格'
          : name === 'sending' ? '发验证码'
          : ['security', 'mfa', 'save', 'logoutother'].includes(name) ? '更换 2FA 中'
          : name;
        w.stage = label;
        item.stage = label;
      }
      if (name === 'sending' && v === 'active') sentAtSec = Date.now() / 1000;
    },
  };
  REBIND_Q.workers.push(w);
  pushLog(`[换绑${slot}][${engine === 'protocol' ? '纯协议' : 'Chrome'}] 开始：${item.email} → ${item.newEmail}`);

  (async () => {
    try {
      try { store.addOrUpdate({ email: item.email, password: item.password, secret: item.secret || undefined }); } catch {}

      if (engine === 'protocol') {
        const proxy = protocolLib.resolveProxy(st, RB_PROTO_PROXY_SEQ++);
        pushLog(`[换绑${slot}] 出站代理：${protocolLib.redactProxy(proxy)}`);
        sentAtSec = Date.now() / 1000;
        w.stage = '协议登录发码';
        item.stage = '协议登录发码';
        const beginRes = await protocolLib.protocolRebindBegin({
          oldEmail: item.email,
          password: item.password,
          totpSecret: item.secret,
          newEmail: item.newEmail,
          proxy,
          timeoutSec: st.protocolTimeoutSec,
          stateFile: w.protoStateFile,
          mailCreds: mailCredForProtocol(item.email),
          pythonPath: st.protocolPython,
          onLog: (m) => pushLog(`[换绑${slot}] ${m}`),
          onSpawn: trackProc,
        });
        if (beginRes && beginRes.mail_refresh_token) saveRotatedMailToken(item.email, beginRes.mail_refresh_token);
        if (!REBIND_Q.workers.includes(w)) return;
        if (!beginRes.ok) throw new Error(beginRes.message || '纯协议登录发码失败');

        w.stage = '自动收码中';
        item.stage = '自动收码中';
        const mailRes = await mailOtp.waitForMailCode({
          email: item.newEmail,
          clientId: item.clientId,
          refreshToken: item.refreshToken,
          mailServer: mailOtp.DEFAULT_MAIL_SERVER,
          maxWaitSec: 180,
          pollSec: 5,
          sinceTs: sentAtSec - 30,
          log: (m) => pushLog(`[换绑${slot}] ${m}`),
          onAttempt: (n) => {
            w.stage = `自动收码第 ${n} 次`;
            item.stage = `自动收码第 ${n} 次`;
          },
          shouldStop: () => !REBIND_Q.workers.includes(w),
        });
        if (mailRes.refreshToken) item.refreshToken = mailRes.refreshToken;
        if (!mailRes.code) throw new Error(mailRes.error || '自动拉取验证码失败');

        w.stage = REBIND_Q.alsoChange2fa ? '校验并换 2FA' : '校验验证码';
        item.stage = w.stage;
        const verRes = await protocolLib.protocolRebindVerify({
          stateFile: w.protoStateFile,
          code: mailRes.code,
          proxy,
          timeoutSec: st.protocolTimeoutSec,
          alsoChange2fa: !!REBIND_Q.alsoChange2fa,
          logoutAll: true,
          pythonPath: st.protocolPython,
          onLog: (m) => pushLog(`[换绑${slot}] ${m}`),
          onPendingSecret: (sec) => {
            store.savePendingEnroll({ email: item.newEmail, secret: sec, mode: 'protocol', createdAt: new Date().toISOString() });
          },
          onSpawn: trackProc,
        });
        if (!verRes.ok) throw new Error(verRes.message || '纯协议验证码校验失败');

        try {
          store.renameEmail(item.email, item.newEmail, { password: item.password, secret: item.secret || undefined, engine: 'protocol' });
        } catch (e) {
          pushLog(`[换绑${slot}] [warn] 更新仓库失败：${e.message}`);
        }
        if (item.clientId && item.refreshToken) {
          try {
            store.saveMailCred(item.newEmail, {
              clientId: item.clientId,
              refreshToken: item.refreshToken,
              mailPassword: item.mailPassword || '',
              mailServer: mailOtp.DEFAULT_MAIL_SERVER,
            });
          } catch {}
        }
        let changed2fa = false;
        let newSecret = '';
        if (verRes.changed2fa && verRes.new_secret) {
          newSecret = totp.normalizeSecret(verRes.new_secret);
          changed2fa = true;
          item.changed2fa = true;
          item.newSecret = newSecret;
          store.addOrUpdate({ email: item.newEmail, password: item.password, secret: newSecret });
          store.clearPendingEnroll();
          try { store.markTwofaChanged(item.newEmail); } catch {}
        } else if (verRes.warn) {
          item.warn = verRes.warn;
        }
        if (verRes.access_token || verRes.session_token) {
          store.saveToken(item.newEmail, {
            accessToken: verRes.access_token || '',
            sessionToken: verRes.session_token || '',
            source: 'protocol_rebind',
          });
        }
        try {
          store.appendRebindHistory({ oldEmail: item.email, newEmail: item.newEmail, changed2fa, newSecretPresent: !!newSecret, engine: 'protocol' });
        } catch {}
        item.status = 'done';
        item.stage = changed2fa ? '已完成（换邮+2FA）' : '已完成（纯协议）';
        pushLog(`[换绑${slot}] 完成 ✅ ${item.email} → ${item.newEmail}${changed2fa ? '（已同步更换 2FA）' : ''}`);
        return;
      }

      const r = await beginEmailRebind(creds, item.newEmail, w.ctl);
      w.browser = r.browser; w.context = r.context; w.page = r.page;
      if (!sentAtSec) sentAtSec = Date.now() / 1000;

      // 用户已停止/取消则不再继续轮询
      if (!REBIND_Q.workers.includes(w) || !browserAlive(w.browser)) {
        throw new Error('换绑会话已取消');
      }

      w.stage = '自动收码中';
      item.stage = '自动收码中';
      const mailRes = await mailOtp.waitForMailCode({
        email: item.newEmail,
        clientId: item.clientId,
        refreshToken: item.refreshToken,
        mailServer: mailOtp.DEFAULT_MAIL_SERVER,
        maxWaitSec: 180,
        pollSec: 5,
        sinceTs: sentAtSec - 30,
        log: (m) => pushLog(`[换绑${slot}] ${m}`),
        onAttempt: (n) => {
          w.stage = `自动收码第 ${n} 次`;
          item.stage = `自动收码第 ${n} 次`;
        },
        shouldStop: () => !REBIND_Q.workers.includes(w) || !browserAlive(w.browser),
      });
      if (mailRes.refreshToken) item.refreshToken = mailRes.refreshToken;
      if (!mailRes.code) throw new Error(mailRes.error || '自动拉取验证码失败');

      w.stage = '校验验证码';
      item.stage = '校验验证码';
      await verifyEmailRebind(w.page, item.newEmail, mailRes.code, w.ctl);

      // 邮箱换绑一旦成功，立即落盘迁移仓库
      try {
        store.renameEmail(item.email, item.newEmail, { password: item.password, secret: item.secret || undefined, engine: 'chrome' });
      } catch (e) {
        pushLog(`[换绑${slot}] [warn] 更新仓库失败：${e.message}`);
      }
      if (item.clientId && item.refreshToken) {
        try {
          store.saveMailCred(item.newEmail, {
            clientId: item.clientId,
            refreshToken: item.refreshToken,
            mailPassword: item.mailPassword || '',
            mailServer: mailOtp.DEFAULT_MAIL_SERVER,
          });
        } catch {}
      }

      let changed2fa = false;
      let newSecret = '';
      if (REBIND_Q.alsoChange2fa) {
        w.stage = '更换 2FA 中';
        item.stage = '更换 2FA 中';
        try {
          const rotCreds = { ...creds, email: item.newEmail };
          newSecret = await rotateTotpAndLogoutOnPage(w.page, rotCreds, w.ctl);
          changed2fa = true;
          item.changed2fa = true;
          item.newSecret = newSecret;
        } catch (e) {
          item.warn = '邮箱已换绑成功，但顺带改 2FA 失败：' + e.message;
          pushLog(`[换绑${slot}] [warn] ${item.warn}`);
        }
      }

      try {
        store.appendRebindHistory({ oldEmail: item.email, newEmail: item.newEmail, changed2fa, newSecretPresent: !!newSecret, engine: 'chrome' });
      } catch {}

      item.status = 'done';
      item.stage = changed2fa ? '已完成（换邮+2FA）' : '已完成';
      pushLog(`[换绑${slot}] 完成 ✅ ${item.email} → ${item.newEmail}${changed2fa ? '（已同步更换 2FA）' : ''}`);
    } catch (e) {
      if (REBIND_Q.workers.includes(w)) {
        item.status = 'failed';
        item.stage = '失败';
        item.error = String((e && e.message) || e);
        pushLog(`[换绑${slot}] 失败：${item.email} → ${item.error}`);
      }
    } finally {
      await closeRebindBatchWorker(w);
      fillRebindBatchSlots();
    }
  })();
}

async function handleRebindBatchAdd(req, res) {
  const b = await readBody(req);
  const oldText = String(b.oldText || '');
  const newText = String(b.newText || '');
  const oldParsed = parseAccountLines(oldText);
  const newLines = newText.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
  const newParsed = [];
  const newErrors = [];
  newLines.forEach((line, idx) => {
    const p = mailOtp.parseNewMailInput(line);
    if (!p || !p.hasAutoToken) {
      newErrors.push(`新邮箱第 ${idx + 1} 行无效（需要 3 或 4 段含 clientId 和 refreshToken）`);
    } else {
      newParsed.push(p);
    }
  });

  if (!oldParsed.items.length) {
    return json(res, 400, { error: '没有可解析的旧账号（每行：旧邮箱----密码----2FA密钥）' });
  }
  if (!newParsed.length) {
    return json(res, 400, { error: '没有可解析的新邮箱接码凭证（每行：新邮箱----密码----clientId----refreshToken 或 3 段）' });
  }
  if (oldParsed.errors.length || newErrors.length) {
    return json(res, 400, {
      error: `存在无法解析的行（旧账号错误 ${oldParsed.errors.length} 条，新邮箱错误 ${newErrors.length} 条），请检查后再配对以免错位`,
      oldErrors: oldParsed.errors.slice(0, 5),
      newErrors: newErrors.slice(0, 5),
    });
  }
  if (oldParsed.items.length !== newParsed.length) {
    return json(res, 400, {
      error: `数量不一致：有效旧账号 ${oldParsed.items.length} 个，有效新邮箱接码凭证 ${newParsed.length} 个。请保持一一对应。`,
    });
  }

  let added = 0, skipped = 0;
  for (let i = 0; i < oldParsed.items.length; i++) {
    const o = oldParsed.items[i];
    const n = newParsed[i];
    const oldKey = o.email.toLowerCase();
    const newKey = n.email.toLowerCase();
    if (oldKey === newKey) { skipped++; continue; }
    const dup = REBIND_Q.items.some((x) =>
      ['pending', 'running'].includes(x.status) &&
      (x.email.toLowerCase() === oldKey || x.newEmail.toLowerCase() === newKey)
    );
    if (dup) { skipped++; continue; }
    REBIND_Q.items.push({
      id: REBIND_BATCH_ID(),
      email: o.email,
      password: o.password,
      secret: o.secret ? totp.normalizeSecret(o.secret) : '',
      newEmail: n.email,
      mailPassword: n.mailPassword || '',
      clientId: n.clientId,
      refreshToken: n.refreshToken,
      status: 'pending',
      stage: '',
      error: '',
      warn: '',
      changed2fa: false,
      newSecret: '',
      slot: '',
      addedAt: new Date().toISOString(),
    });
    added++;
  }
  pushLog(`批量换绑队列：新增 ${added} 对` + (skipped ? `，跳过重复/同邮 ${skipped} 对` : ''));
  json(res, 200, { ok: true, added, skipped, total: REBIND_Q.items.length });
}

async function handleRebindBatchStart(req, res) {
  const b = await readBody(req);
  const engine = normEngine(b.engine);
  if (rebindBatchBusy()) return json(res, 409, { error: '批量换绑队列已经在运行中。' });
  if (['phase1', 'codex', 'rebind_running', 'rebind_code'].includes(S.phase)) {
    return json(res, 409, { error: '当前有单账号任务或换绑会话在进行，请先结束或取消。' });
  }
  if (queueRunning() || Q.workers.length) return json(res, 409, { error: '原 2FA 队列仍有活跃任务或槽位，请先释放。' });
  if (S.sub2ExportBusy) return json(res, 409, { error: '正在导出 sub2api JSON，请稍候。' });

  const pending = REBIND_Q.items.filter((x) => x.status === 'pending');
  if (!pending.length) return json(res, 400, { error: '批量换绑队列里没有待执行的任务。' });

  const st = store.loadSettings();
  const needSite = pending.filter((x) => !x.secret);
  if (engine === 'protocol' && needSite.length) {
    return json(res, 400, { error: `纯协议模式要求所有旧账号都带 2FA 密钥（有 ${needSite.length} 个缺失）。` });
  }
  if (needSite.length && !st.twofaSiteUrl) {
    return json(res, 400, { error: `有 ${needSite.length} 个旧账号没填 2FA 密钥，且未配置 2FA 网站。` });
  }

  const maxSlots = engine === 'protocol' ? 20 : 5;
  const defaultSlots = engine === 'protocol' ? (parseInt(st.protocolSlots, 10) || 5) : 2;
  REBIND_Q.engine = engine;
  REBIND_Q.concurrency = Math.min(maxSlots, Math.max(1, parseInt(b.concurrency, 10) || defaultSlots));
  REBIND_Q.alsoChange2fa = !!b.alsoChange2fa;
  REBIND_Q.running = true;
  REBIND_Q.stopRequested = false;

  await cleanupBrowser();
  S.phase = 'queue';
  S.error = '';
  pushLog(`批量换绑邮箱启动（${engine === 'protocol' ? '纯协议' : '无痕 Chrome'}）：并发 ${REBIND_Q.concurrency}，待处理 ${pending.length} 对` + (REBIND_Q.alsoChange2fa ? '（完成后紧接着换 2FA）' : ''));
  fillRebindBatchSlots();
  json(res, 200, { ok: true, engine, concurrency: REBIND_Q.concurrency, total: pending.length });
}

async function handleRebindBatchStop(req, res) {
  if (REBIND_Q.running) {
    REBIND_Q.stopRequested = true;
    pushLog('批量换绑队列：已请求停止补位，已开始的将继续完成。');
    maybeFinishRebindBatch();
  }
  json(res, 200, { ok: true });
}

async function handleRebindBatchClear(req, res) {
  if (rebindBatchBusy()) return json(res, 409, { error: '批量换绑队列仍在运行中，请先停止并等待槽位释放。' });
  const mode = String((await readBody(req)).mode || 'all');
  if (mode === 'done') REBIND_Q.items = REBIND_Q.items.filter((x) => !['done', 'failed'].includes(x.status));
  else REBIND_Q.items = [];
  json(res, 200, { ok: true, total: REBIND_Q.items.length });
}

async function handleRebindBatchRemove(req, res) {
  const id = String((await readBody(req)).id || '');
  if (REBIND_Q.workers.some((w) => w.itemId === id)) {
    return json(res, 409, { error: '该账号正在执行中，不能移除。' });
  }
  const before = REBIND_Q.items.length;
  REBIND_Q.items = REBIND_Q.items.filter((x) => x.id !== id);
  json(res, 200, { ok: REBIND_Q.items.length !== before });
}

async function handleRebindBatchExport(req, res, u) {
  const kind = String((u && u.query && u.query.kind) || 'ok');
  const lines = [];
  for (const it of REBIND_Q.items) {
    if (kind === 'failed' && it.status === 'failed') {
      lines.push([it.email, it.password, it.secret || ''].join('----'));
    } else if (kind === 'ok' && it.status === 'done') {
      lines.push([it.newEmail, it.password, it.newSecret || it.secret || ''].join('----'));
    }
  }
  json(res, 200, { ok: true, count: lines.length, text: lines.join('\n') });
}

async function handleReset(req, res) {
  if (queueRunning()) return json(res, 409, { error: '队列还在跑，请先点「停止队列」。' });
  if (rebindBatchBusy()) return json(res, 409, { error: '批量换绑队列还在跑，请先停止。' });
  if (S.phase === 'rebind_running' || S.phase === 'rebind_code') return json(res, 409, { error: '当前有换绑邮箱会话在进行，请先完成或取消。' });
  await resetAll();
  json(res, 200, { ok: true });
}

const server = http.createServer(async (req, res) => {
  const u = url.parse(req.url, true);
  try {
    if (req.method === 'GET' && (u.pathname === '/' || u.pathname === '/index.html')) return serveStatic(res, 'index.html');
    if (req.method === 'GET' && u.pathname.startsWith('/public/')) return serveStatic(res, u.pathname.slice('/public/'.length));
    if (req.method === 'GET' && u.pathname === '/api/state') return json(res, 200, snapshot());
    if (req.method === 'GET' && u.pathname === '/api/protocol/status') {
      const info = await protocolLib.checkProtocolEnv(store.loadSettings());
      return json(res, 200, info);
    }
    if (req.method === 'GET' && u.pathname === '/api/debug') return await handleDebug(req, res);
    if (req.method === 'GET' && u.pathname === '/api/browser/frame') return await handleBrowserFrame(req, res, u);
    if (req.method === 'POST' && u.pathname === '/api/browser/click') return await handleBrowserInput(req, res, 'click');
    if (req.method === 'POST' && u.pathname === '/api/browser/wheel') return await handleBrowserInput(req, res, 'wheel');
    if (req.method === 'POST' && u.pathname === '/api/browser/type') return await handleBrowserInput(req, res, 'type');
    if (req.method === 'POST' && u.pathname === '/api/browser/key') return await handleBrowserInput(req, res, 'key');
    if (req.method === 'POST' && u.pathname === '/api/browser/nav') return await handleBrowserNav(req, res);
    if (req.method === 'POST' && u.pathname === '/api/start') return await handleStart(req, res);
    if (req.method === 'GET' && u.pathname === '/api/rebind/history') {
      const hist = store.loadRebindHistory();
      return json(res, 200, { ok: true, total: hist.length, history: hist });
    }
    if (req.method === 'POST' && u.pathname === '/api/rebind/begin') return await handleRebindBegin(req, res);
    if (req.method === 'POST' && u.pathname === '/api/rebind/resend') return await handleRebindResend(req, res);
    if (req.method === 'POST' && u.pathname === '/api/rebind/poll-mail') return await handleRebindPollMail(req, res);
    if (req.method === 'POST' && u.pathname === '/api/rebind/verify') return await handleRebindVerify(req, res);
    if (req.method === 'POST' && u.pathname === '/api/rebind/batch/add') return await handleRebindBatchAdd(req, res);
    if (req.method === 'POST' && u.pathname === '/api/rebind/batch/start') return await handleRebindBatchStart(req, res);
    if (req.method === 'POST' && u.pathname === '/api/rebind/batch/stop') return await handleRebindBatchStop(req, res);
    if (req.method === 'POST' && u.pathname === '/api/rebind/batch/clear') return await handleRebindBatchClear(req, res);
    if (req.method === 'POST' && u.pathname === '/api/rebind/batch/remove') return await handleRebindBatchRemove(req, res);
    if (req.method === 'GET' && u.pathname === '/api/rebind/batch/export') return await handleRebindBatchExport(req, res, u);
    if (req.method === 'POST' && u.pathname === '/api/queue/add') return await handleQueueAdd(req, res);
    if (req.method === 'POST' && u.pathname === '/api/queue/start') return await handleQueueStart(req, res);
    if (req.method === 'POST' && u.pathname === '/api/queue/stop') return await handleQueueStop(req, res);
    if (req.method === 'POST' && u.pathname === '/api/queue/clear') return await handleQueueClear(req, res);
    if (req.method === 'POST' && u.pathname === '/api/queue/remove') return await handleQueueRemove(req, res);
    if (req.method === 'POST' && u.pathname === '/api/codex') return await handleCodex(req, res);
    if (req.method === 'POST' && u.pathname === '/api/cancel') return await handleCancel(req, res);
    if (req.method === 'POST' && u.pathname === '/api/reset') return await handleReset(req, res);
    if (req.method === 'GET' && u.pathname === '/api/vault') return json(res, 200, vaultSnapshot());
    if (req.method === 'POST' && u.pathname === '/api/vault/add') return await handleVaultAdd(req, res);
    if (req.method === 'POST' && u.pathname === '/api/vault/delete') return await handleVaultDelete(req, res);
    if (req.method === 'POST' && u.pathname === '/api/vault/meta') return await handleVaultMeta(req, res);
    if (req.method === 'POST' && u.pathname === '/api/vault/category') return await handleVaultCategory(req, res);
    if (req.method === 'POST' && u.pathname === '/api/vault/mail-creds/import') return await handleVaultMailCredsImport(req, res);
    if (req.method === 'POST' && u.pathname === '/api/vault/mail-creds/set') return await handleVaultMailCredsSet(req, res);
    if (req.method === 'POST' && u.pathname === '/api/vault/check-alive') return await handleVaultCheckAlive(req, res);
    if (req.method === 'POST' && u.pathname === '/api/vault/check-alive/stop') return await handleVaultCheckAliveStop(req, res);
    if (req.method === 'POST' && u.pathname === '/api/sub2api/export') return await handleSub2Export(req, res);
    if (req.method === 'POST' && u.pathname === '/api/sub2api/stop') return await handleSub2Stop(req, res);
    if (req.method === 'GET' && u.pathname === '/api/sub2api/status') return await handleSub2Status(req, res);
    if (req.method === 'GET' && u.pathname === '/api/sub2api/events') return await handleSub2Events(req, res, u);
    if (req.method === 'GET' && u.pathname === '/api/sub2api/download') return await handleSub2Download(req, res, u);
    if (req.method === 'POST' && u.pathname === '/api/sub2api/clear') return await handleSub2ClearFile(req, res, u);
    if (req.method === 'GET' && u.pathname === '/api/settings') return json(res, 200, settingsSnapshot());
    if (req.method === 'POST' && u.pathname === '/api/settings') return await handleSettingsSave(req, res);
    if (req.method === 'GET' && u.pathname === '/api/update/status') return await handleUpdateStatus(req, res, u);
    if (req.method === 'POST' && u.pathname === '/api/update/dismiss') return await handleUpdateDismiss(req, res);
    if (req.method === 'POST' && u.pathname === '/api/update/apply') return await handleUpdateApply(req, res);
    if (req.method === 'GET' && u.pathname === '/api/preview-totp') {
      try { return json(res, 200, { code: totp.generate(totp.normalizeSecret(String(u.query.secret || ''))), remaining: totp.remaining() }); }
      catch (e) { return json(res, 400, { error: e.message }); }
    }
    res.writeHead(404); res.end('not found');
  } catch (e) {
    console.error(e);
    try { json(res, 500, { error: e.message }); } catch {}
  }
});

server.listen(PORT, HOST, () => {
  const address = `http://${HOST}:${PORT}`;
  console.log(`ChatGPT 2FA 工具已启动： ${address}`);
  // 常驻守护：自动化 Chrome 窗口一出现就立刻藏掉（不进任务栏 / Alt-Tab）
  try {
    const b = require('./lib/browser');
    if (b && typeof b.startChromeWindowWatcher === 'function') b.startChromeWindowWatcher();
  } catch (e) { console.log('[warn] Chrome 窗口隐藏守护启动失败：' + (e && e.message)); }
  if (process.env.NOAUTO !== '1' && process.platform === 'win32') {
    try {
      require('child_process').spawn('cmd', ['/c', 'start', '', address], { detached: true, stdio: 'ignore' }).unref();
    } catch {}
  }
  if (process.env.DISABLE_UPDATE_CHECK !== '1') {
    try {
      if (store.loadSettings().autoCheckUpdate) {
        setTimeout(() => {
          updater.checkForUpdate().then((r) => {
            if (r && r.ok && r.hasUpdate) {
              console.log(`[更新提示] 发现新版本 ${r.remoteVersion ? 'v' + r.remoteVersion : r.remoteSha}（当前 v${r.localVersion}${r.localSha ? '/' + r.localSha : ''}），可在网页端确认一键更新。`);
            }
          }).catch(() => {});
        }, 2000).unref();
      }
    } catch {}
  }
});
