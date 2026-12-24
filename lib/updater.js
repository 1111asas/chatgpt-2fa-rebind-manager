'use strict';

/**
 * GitHub 自动检测更新与安全快进更新模块。
 *
 * - 优先使用 GitHub REST API 检查提交与版本号，失败时回退 `git ls-remote`。
 * - 强制使用 HTTP/1.1 执行远程 git 命令，避免代理下 schannel HTTP/2 握手失败。
 * - 自动更新仅执行 `git pull --ff-only`，本地有未提交修改时拒绝覆盖，绝不触碰 data/。
 */

const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');

const ROOT = path.join(__dirname, '..');
const DEFAULT_REPO = '1111asas/chatgpt-2fa-rebind-manager';
const DEFAULT_BRANCH = 'main';
const CACHE_TTL_MS = 10 * 60 * 1000;

const _cache = new Map();

function runGit(args, { cwd = ROOT, timeoutMs = 15000 } = {}) {
  return new Promise((resolve) => {
    execFile(
      'git',
      ['-c', 'http.version=HTTP/1.1', ...args],
      { cwd, timeout: timeoutMs, windowsHide: true, encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 },
      (error, stdout, stderr) => {
        resolve({
          ok: !error,
          stdout: String(stdout || '').trim(),
          stderr: String(stderr || '').trim(),
          error,
        });
      }
    );
  });
}

function runNpmInstall(cwd, timeoutMs = 120000) {
  return new Promise((resolve) => {
    const isWin = process.platform === 'win32';
    const cmd = isWin ? 'cmd.exe' : 'npm';
    const args = isWin
      ? ['/d', '/s', '/c', 'npm install --no-audit --no-fund']
      : ['install', '--no-audit', '--no-fund'];
    execFile(
      cmd,
      args,
      { cwd, timeout: timeoutMs, windowsHide: true, encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 },
      (error, stdout, stderr) => {
        resolve({
          ok: !error,
          stdout: String(stdout || '').trim(),
          stderr: String(stderr || '').trim(),
          error,
        });
      }
    );
  });
}

function parseGithubRepo(remoteUrl) {
  const s = String(remoteUrl || '').trim();
  if (!s) return DEFAULT_REPO;
  const m = s.match(/github\.com[/:]([^/\s]+)\/([^/\s]+?)(?:\.git)?\/?$/i);
  if (m && m[1] && m[2]) return `${m[1]}/${m[2]}`;
  return DEFAULT_REPO;
}

function compareSemver(a, b) {
  const pa = String(a || '').trim().replace(/^v/i, '').split('.').map((x) => parseInt(x, 10) || 0);
  const pb = String(b || '').trim().replace(/^v/i, '').split('.').map((x) => parseInt(x, 10) || 0);
  const len = Math.max(pa.length, pb.length, 3);
  for (let i = 0; i < len; i++) {
    const va = pa[i] || 0;
    const vb = pb[i] || 0;
    if (va > vb) return 1;
    if (va < vb) return -1;
  }
  return 0;
}

function readPackageVersion(rootDir = ROOT) {
  try {
    const raw = fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8');
    const pkg = JSON.parse(raw);
    return String((pkg && pkg.version) || '0.0.0').trim();
  } catch {
    return '0.0.0';
  }
}

async function readLocalInfo(rootDir = ROOT) {
  const localVersion = readPackageVersion(rootDir);
  const gitPath = path.join(rootDir, '.git');
  const isGitRepo = fs.existsSync(gitPath);
  if (!isGitRepo) {
    return {
      isGitRepo: false,
      repo: DEFAULT_REPO,
      repoUrl: `https://github.com/${DEFAULT_REPO}`,
      branch: DEFAULT_BRANCH,
      localVersion,
      localSha: '',
      localShort: '',
      dirty: false,
    };
  }

  const [branchRes, headRes, remoteRes, statusRes] = await Promise.all([
    runGit(['rev-parse', '--abbrev-ref', 'HEAD'], { cwd: rootDir }),
    runGit(['rev-parse', 'HEAD'], { cwd: rootDir }),
    runGit(['remote', 'get-url', 'origin'], { cwd: rootDir }),
    runGit(['status', '--porcelain', '--untracked-files=no'], { cwd: rootDir }),
  ]);

  const rawBranch = branchRes.ok ? branchRes.stdout.trim() : '';
  const branch = (rawBranch && rawBranch !== 'HEAD') ? rawBranch : DEFAULT_BRANCH;
  const localSha = headRes.ok ? headRes.stdout.trim() : '';
  const repo = parseGithubRepo(remoteRes.ok ? remoteRes.stdout : '');
  const dirty = !!(statusRes.ok && statusRes.stdout.trim());

  return {
    isGitRepo: true,
    repo,
    repoUrl: `https://github.com/${repo}`,
    branch,
    localVersion,
    localSha,
    localShort: localSha ? localSha.slice(0, 7) : '',
    dirty,
  };
}

async function fetchJson(url, timeoutMs = 10000) {
  const resp = await fetch(url, {
    headers: {
      Accept: 'application/vnd.github+json',
      'User-Agent': 'chatgpt-2fa-rebind-manager-updater',
    },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  return await resp.json();
}

function clearCache(rootDir) {
  if (rootDir) _cache.delete(path.resolve(rootDir));
  else _cache.clear();
}

async function checkForUpdate({ rootDir = ROOT, force = false, cacheMs = CACHE_TTL_MS } = {}) {
  const cacheKey = path.resolve(rootDir);
  const cached = _cache.get(cacheKey);
  if (!force && cached && Date.now() - cached.ts < cacheMs) {
    return { ...cached.data, cached: true };
  }

  const info = await readLocalInfo(rootDir);
  const checkedAt = new Date().toISOString();
  let remoteSha = '';
  let remoteVersion = '';
  let commits = [];
  let aheadBy = 0;
  let compareOk = false;
  let apiErr = '';
  let fetchOk = false;

  // Primary: GitHub REST API
  try {
    const commitData = await fetchJson(
      `https://api.github.com/repos/${info.repo}/commits/${encodeURIComponent(info.branch)}`,
      10000
    );
    remoteSha = String((commitData && commitData.sha) || '').trim();
    if (remoteSha) fetchOk = true;
    const msg = String((commitData && commitData.commit && commitData.commit.message) || '').split('\n')[0].trim();
    const date = String((commitData && commitData.commit && commitData.commit.committer && commitData.commit.committer.date) || '');
    if (remoteSha && msg) {
      commits = [{ sha: remoteSha.slice(0, 7), message: msg, date }];
    }
  } catch (e) {
    apiErr = String((e && e.message) || e);
  }

  // Best-effort remote package.json version
  try {
    const pkgResp = await fetch(
      `https://raw.githubusercontent.com/${info.repo}/${encodeURIComponent(info.branch)}/package.json`,
      {
        headers: { 'User-Agent': 'chatgpt-2fa-rebind-manager-updater' },
        signal: AbortSignal.timeout(8000),
      }
    );
    if (pkgResp.ok) {
      const pkg = await pkgResp.json();
      remoteVersion = String((pkg && pkg.version) || '').trim();
    }
  } catch {}

  // Compare API for commit list & ahead/behind accuracy
  if (fetchOk && info.localSha && remoteSha && info.localSha !== remoteSha) {
    try {
      const cmp = await fetchJson(
        `https://api.github.com/repos/${info.repo}/compare/${encodeURIComponent(info.localSha)}...${encodeURIComponent(info.branch)}`,
        10000
      );
      if (cmp && typeof cmp === 'object') {
        compareOk = true;
        aheadBy = Number(cmp.ahead_by || 0);
        if (Array.isArray(cmp.commits) && cmp.commits.length) {
          commits = cmp.commits.slice(-5).reverse().map((c) => ({
            sha: String((c && c.sha) || '').slice(0, 7),
            message: String((c && c.commit && c.commit.message) || '').split('\n')[0].trim(),
            date: String((c && c.commit && c.commit.committer && c.commit.committer.date) || ''),
          }));
        }
        if (cmp.status === 'behind') aheadBy = 0;
      }
    } catch {}
  }

  // Fallback: git ls-remote
  if (!fetchOk && info.isGitRepo) {
    const ls = await runGit(['ls-remote', 'origin', `refs/heads/${info.branch}`], { cwd: rootDir, timeoutMs: 12000 });
    if (ls.ok && ls.stdout) {
      const firstLine = ls.stdout.split(/\r?\n/)[0] || '';
      const sha = firstLine.split(/\s+/)[0] || '';
      if (/^[0-9a-f]{7,40}$/i.test(sha)) {
        remoteSha = sha;
        fetchOk = true;
        apiErr = '';
      }
    } else if (ls.stderr || (ls.error && ls.error.message)) {
      apiErr = apiErr || ls.stderr || ls.error.message;
    }
  }

  let hasUpdate = false;
  if (fetchOk) {
    if (info.isGitRepo && info.localSha && remoteSha) {
      if (info.localSha === remoteSha) {
        hasUpdate = false;
      } else if (compareOk) {
        hasUpdate = aheadBy > 0;
      } else {
        const anc = await runGit(['merge-base', '--is-ancestor', remoteSha, 'HEAD'], { cwd: rootDir, timeoutMs: 5000 });
        hasUpdate = !anc.ok;
      }
    } else if (remoteVersion) {
      hasUpdate = compareSemver(remoteVersion, info.localVersion) > 0;
    }
  }

  const data = {
    ok: fetchOk,
    checkedAt,
    repo: info.repo,
    repoUrl: info.repoUrl,
    branch: info.branch,
    isGitRepo: info.isGitRepo,
    canAutoUpdate: info.isGitRepo && !info.dirty,
    dirty: info.dirty,
    localVersion: info.localVersion,
    remoteVersion: remoteVersion || '',
    localSha: info.localShort,
    localFullSha: info.localSha,
    remoteSha: remoteSha ? remoteSha.slice(0, 7) : '',
    remoteFullSha: remoteSha,
    aheadBy,
    hasUpdate,
    commits: hasUpdate ? commits : [],
    error: fetchOk ? '' : (apiErr || '无法连接 GitHub 检查更新'),
  };

  if (fetchOk) {
    _cache.set(cacheKey, { ts: Date.now(), data });
  }
  return data;
}

async function applyUpdate({ rootDir = ROOT, onLog = null } = {}) {
  const emit = typeof onLog === 'function' ? onLog : () => {};
  const info = await readLocalInfo(rootDir);

  if (!info.isGitRepo) {
    return {
      ok: false,
      code: 'NOT_GIT_REPO',
      message: '当前目录不是 Git 仓库，请前往 GitHub 下载最新版本覆盖（保留 data/ 目录即可）。',
      repoUrl: info.repoUrl,
    };
  }
  if (info.dirty) {
    return {
      ok: false,
      code: 'DIRTY_WORKTREE',
      message: '检测到本地有未提交的代码修改，为防止覆盖已取消自动更新；请先处理本地改动后再更新。',
    };
  }

  const beforeSha = info.localSha;
  emit(`正在拉取远端 ${info.branch} 更新…`);
  const fetchRes = await runGit(['fetch', 'origin', info.branch], { cwd: rootDir, timeoutMs: 30000 });
  if (!fetchRes.ok) {
    return {
      ok: false,
      code: 'FETCH_FAILED',
      message: `拉取远端失败：${fetchRes.stderr || (fetchRes.error && fetchRes.error.message) || '网络异常'}`,
    };
  }

  const pullRes = await runGit(['pull', '--ff-only', 'origin', info.branch], { cwd: rootDir, timeoutMs: 30000 });
  if (!pullRes.ok) {
    return {
      ok: false,
      code: 'PULL_FAILED',
      message: `快进合并失败（可能存在分叉）：${pullRes.stderr || (pullRes.error && pullRes.error.message) || '请手动处理'}`,
    };
  }

  const afterRes = await runGit(['rev-parse', 'HEAD'], { cwd: rootDir, timeoutMs: 5000 });
  const afterSha = afterRes.ok ? afterRes.stdout.trim() : beforeSha;
  const updated = !!(beforeSha && afterSha && beforeSha !== afterSha);

  let npmInstalled = false;
  if (updated) {
    const diffRes = await runGit(['diff', '--name-only', beforeSha, afterSha], { cwd: rootDir, timeoutMs: 8000 });
    const changedFiles = diffRes.ok ? diffRes.stdout.split(/\r?\n/).map((x) => x.trim()) : [];
    if (changedFiles.includes('package.json') || changedFiles.includes('package-lock.json')) {
      emit('检测到依赖清单变更，正在执行 npm install …');
      const npmRes = await runNpmInstall(rootDir, 120000);
      if (!npmRes.ok) {
        clearCache(rootDir);
        return {
          ok: false,
          code: 'NPM_INSTALL_FAILED',
          message: `代码已拉取，但安装依赖失败：${npmRes.stderr || (npmRes.error && npmRes.error.message) || '请手动运行 npm install'}`,
        };
      }
      npmInstalled = true;
    }
  }

  clearCache(rootDir);
  const newVersion = readPackageVersion(rootDir);
  const message = updated
    ? `更新成功：${beforeSha.slice(0, 7)} → ${afterSha.slice(0, 7)}（v${newVersion}）${npmInstalled ? '，已同步依赖' : ''}`
    : `当前已是最新版本（v${newVersion} / ${afterSha.slice(0, 7)}）`;
  emit(message);

  return {
    ok: true,
    updated,
    beforeSha: beforeSha.slice(0, 7),
    afterSha: afterSha.slice(0, 7),
    newVersion,
    npmInstalled,
    message,
  };
}

module.exports = {
  DEFAULT_REPO,
  DEFAULT_BRANCH,
  checkForUpdate,
  applyUpdate,
  readLocalInfo,
  compareSemver,
  parseGithubRepo,
  clearCache,
};
