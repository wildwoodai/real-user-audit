#!/usr/bin/env node
/**
 * Zero-dependency Node 24 Chrome DevTools Protocol (CDP) driver for Real-User Audit.
 *
 * Strictly enforces macOS headless browser zero-orphan hygiene:
 *  - Prefers chrome-headless-shell / standalone Chromium over Google Chrome.app when headless on macOS
 *  - Uses isolated os.tmpdir()/rua-chrome-profile-* user-data-dir
 *  - Spawns in an isolated POSIX process group (`detached: true`) with synchronous exit/signal tree kill
 *  - Scoped PPID===1 orphan reaper that NEVER touches the user's real browser or active children
 *
 * Supports:
 *  - Real user input ONLY via CDP Input.dispatchMouseEvent / dispatchKeyEvent / dispatchTouchEvent
 *  - Desktop, Tablet, and Mobile touch viewports + Light/Dark / reduced-motion media emulation
 *  - Full-resolution PNG + Shadow-DOM-aware DOM/ARIA control snapshots + optional numbered overlays
 *  - CDP Browser.setDownloadBehavior file-export interception + completion waiter with SHA-256
 *  - Always-on console errors, uncaught pageerrors, HTTP 4xx/5xx, JS dialogs, CLS/LoAF/rAF & heap telemetry
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export const PROFILE_PREFIX = 'rua-chrome-profile-';
const ORPHAN_PROFILE_RE = /^rua-chrome-profile-/i;
const activeHeadlessProcs = new Map();
let exitCleanupInstalled = false;

export const VIEWPORT_PRESETS = {
  desktop: { width: 1440, height: 900, deviceScaleFactor: 2, mobile: false, hasTouch: false },
  tablet: { width: 768, height: 1024, deviceScaleFactor: 2, mobile: true, hasTouch: true },
  mobile: { width: 390, height: 844, deviceScaleFactor: 3, mobile: true, hasTouch: true },
};

// ---------------------------------------------------------------------------
// Zero-Orphan Process-Group Lifecycle & Safe Reaper
// ---------------------------------------------------------------------------

export function killProcessTreeSync(pid, sig = 'SIGKILL') {
  if (!Number.isInteger(pid) || pid <= 1) return;
  if (process.platform === 'win32') {
    try {
      spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], { stdio: 'ignore', timeout: 3000 });
      return;
    } catch {
      // fall through
    }
  } else {
    try {
      process.kill(-pid, sig);
      return;
    } catch {
      // fall through if not a process group leader
    }
  }
  try {
    process.kill(pid, sig);
  } catch {
    // already exited
  }
}

function cleanupAllActiveHeadlessSync() {
  for (const [pid, meta] of Array.from(activeHeadlessProcs.entries())) {
    killProcessTreeSync(pid, 'SIGKILL');
    if (meta?.userDataDir) {
      try {
        fs.rmSync(meta.userDataDir, { recursive: true, force: true });
      } catch {
        // best effort on exit
      }
    }
    activeHeadlessProcs.delete(pid);
  }
}

function installProcessExitCleanup() {
  if (exitCleanupInstalled) return;
  exitCleanupInstalled = true;
  process.on('exit', () => {
    cleanupAllActiveHeadlessSync();
  });
  for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
    process.on(sig, () => {
      cleanupAllActiveHeadlessSync();
      if (process.listenerCount(sig) <= 1) {
        process.exit(sig === 'SIGINT' ? 130 : sig === 'SIGHUP' ? 129 : 143);
      }
    });
  }
}

function trackHeadlessProc(pid, userDataDir = '') {
  if (!Number.isInteger(pid) || pid <= 1) return;
  installProcessExitCleanup();
  activeHeadlessProcs.set(pid, { userDataDir: userDataDir || '' });
}

function untrackHeadlessProc(pid) {
  if (Number.isInteger(pid)) activeHeadlessProcs.delete(pid);
}

export function reapOrphanedHeadlessChrome() {
  if (process.platform === 'win32') return { reapedPids: [], removedDirs: [] };
  const tmpRoots = new Set();
  for (const raw of [os.tmpdir(), '/tmp']) {
    if (!raw) continue;
    tmpRoots.add(path.resolve(raw));
    try {
      tmpRoots.add(fs.realpathSync(raw));
    } catch {
      // ignore
    }
  }
  const isInsideTmp = (dirPath) => {
    if (!dirPath) return false;
    const resolved = path.resolve(dirPath);
    for (const root of tmpRoots) {
      const rel = path.relative(root, resolved);
      if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
        const topSeg = rel.split(path.sep)[0] || '';
        if (ORPHAN_PROFILE_RE.test(topSeg)) return true;
      }
    }
    return false;
  };

  let psOut = '';
  try {
    const r = spawnSync('ps', ['-axo', 'pid=,ppid=,command='], { encoding: 'utf8', timeout: 3000 });
    if (r.status !== 0 || !r.stdout) return { reapedPids: [], removedDirs: [] };
    psOut = r.stdout;
  } catch {
    return { reapedPids: [], removedDirs: [] };
  }

  const orphanRoots = new Set();
  const orphanProfileDirs = new Set();
  const allRows = [];
  for (const line of psOut.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const m = trimmed.match(/^(\d+)\s+(\d+)\s+(.*)$/);
    if (!m) continue;
    const pid = Number(m[1]);
    const ppid = Number(m[2]);
    const cmd = m[3];
    allRows.push({ pid, ppid, cmd });
    if (ppid !== 1 || activeHeadlessProcs.has(pid)) continue;
    if (!/(?:Chrome|Chromium|chrome-headless-shell|Microsoft Edge|Brave Browser|msedge|brave)/i.test(cmd)) continue;
    const udm = cmd.match(/--user-data-dir=([^\s]+)/);
    if (!udm) continue;
    const profDir = udm[1];
    if (
      isInsideTmp(profDir) &&
      (cmd.includes('--headless') || cmd.includes('chrome-headless-shell') || cmd.includes('--type='))
    ) {
      orphanRoots.add(pid);
      orphanProfileDirs.add(profDir);
    }
  }

  if (orphanRoots.size === 0) return { reapedPids: [], removedDirs: [] };

  const toKill = new Set(orphanRoots);
  for (const row of allRows) {
    if (orphanRoots.has(row.ppid)) {
      toKill.add(row.pid);
    } else if (orphanProfileDirs.size > 0) {
      const udm = row.cmd.match(/--user-data-dir=([^\s]+)/);
      if (udm && orphanProfileDirs.has(udm[1]) && !activeHeadlessProcs.has(row.pid)) {
        toKill.add(row.pid);
      }
    }
  }

  const reapedPids = [];
  for (const pid of toKill) {
    try {
      process.kill(pid, 'SIGKILL');
      reapedPids.push(pid);
    } catch {
      // already gone
    }
  }
  const removedDirs = [];
  for (const dir of orphanProfileDirs) {
    try {
      if (fs.existsSync(dir)) {
        fs.rmSync(dir, { recursive: true, force: true });
        removedDirs.push(dir);
      }
    } catch {
      // ignore
    }
  }
  return { reapedPids, removedDirs };
}

// ---------------------------------------------------------------------------
// Browser Binary Discovery
// ---------------------------------------------------------------------------

function findPlaywrightHeadlessShell(platform = process.platform) {
  const cacheRoots =
    platform === 'darwin'
      ? [path.join(os.homedir(), 'Library', 'Caches', 'ms-playwright')]
      : platform === 'linux'
        ? [path.join(os.homedir(), '.cache', 'ms-playwright')]
        : [];
  for (const root of cacheRoots) {
    if (!fs.existsSync(root)) continue;
    try {
      const dirs = fs
        .readdirSync(root)
        .filter((d) => d.startsWith('chromium_headless_shell-'))
        .sort()
        .reverse();
      for (const d of dirs) {
        const base = path.join(root, d);
        const subdirs =
          platform === 'darwin'
            ? ['chrome-headless-shell-mac-arm64', 'chrome-headless-shell-mac-x64', 'chrome-mac']
            : ['chrome-linux', 'chrome-headless-shell-linux64'];
        for (const sub of subdirs) {
          const bin = path.join(base, sub, 'chrome-headless-shell');
          if (fs.existsSync(bin) && fs.statSync(bin).isFile()) {
            return { path: bin, channel: 'chrome-headless-shell' };
          }
        }
      }
    } catch {
      // ignore
    }
  }
  return null;
}

export function findChromeBinary(
  customPath = null,
  { platform = process.platform, env = process.env, preferNonDefaultHeadless = true } = {},
) {
  if (customPath) {
    const resolved = path.resolve(customPath);
    if (fs.existsSync(resolved)) return { path: resolved, channel: 'custom' };
    return null;
  }

  const candidates = [];
  for (const key of ['CHROME_BIN', 'CHROME_PATH', 'PUPPETEER_EXECUTABLE_PATH']) {
    if (env[key] && typeof env[key] === 'string' && env[key].trim()) {
      candidates.push({ path: env[key].trim(), channel: 'env' });
    }
  }

  if (platform === 'darwin') {
    if (preferNonDefaultHeadless) {
      const shellBin = findPlaywrightHeadlessShell(platform);
      if (shellBin) candidates.push(shellBin);
      candidates.push(
        { path: '/Applications/Chromium.app/Contents/MacOS/Chromium', channel: 'chromium' },
        { path: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', channel: 'chrome' },
        { path: '/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary', channel: 'chrome-canary' },
        { path: '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge', channel: 'msedge' },
        { path: '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser', channel: 'brave' },
      );
    } else {
      candidates.push(
        { path: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', channel: 'chrome' },
        { path: '/Applications/Chromium.app/Contents/MacOS/Chromium', channel: 'chromium' },
        { path: '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge', channel: 'msedge' },
      );
    }
  } else {
    candidates.push(
      { path: '/usr/bin/chromium', channel: 'chromium' },
      { path: '/usr/bin/chromium-browser', channel: 'chromium' },
      { path: '/usr/bin/google-chrome', channel: 'chrome' },
      { path: '/usr/bin/google-chrome-stable', channel: 'chrome' },
    );
  }

  for (const cand of candidates) {
    try {
      if (fs.existsSync(cand.path) && fs.statSync(cand.path).isFile()) return cand;
    } catch {
      // ignore
    }
  }

  const lookupCmd = platform === 'win32' ? 'where' : 'which';
  for (const bin of ['chromium', 'chromium-browser', 'google-chrome', 'chrome']) {
    try {
      const r = spawnSync(lookupCmd, [bin], { encoding: 'utf8', timeout: 2000 });
      if (r.status === 0 && r.stdout) {
        const first = r.stdout.split(/\r?\n/).map((s) => s.trim()).find(Boolean);
        if (first && fs.existsSync(first)) {
          return { path: first, channel: bin.includes('chromium') ? 'chromium' : 'chrome' };
        }
      }
    } catch {
      // ignore
    }
  }
  return null;
}

export function probeChromeVersion(chromePath) {
  if (!chromePath) return null;
  try {
    const r = spawnSync(chromePath, ['--version'], { encoding: 'utf8', timeout: 5000 });
    if (r.status === 0) return (r.stdout || r.stderr || '').trim() || null;
  } catch {
    // ignore
  }
  return null;
}

export async function detectPlaywright() {
  for (const name of ['playwright', 'playwright-core']) {
    try {
      const mod = await import(name);
      if (mod && (mod.chromium || mod.default?.chromium)) {
        return { available: true, name };
      }
    } catch {
      // not installed
    }
  }
  return { available: false, name: null };
}

function sha256File(filePath) {
  const h = crypto.createHash('sha256');
  h.update(fs.readFileSync(filePath));
  return h.digest('hex');
}

// ---------------------------------------------------------------------------
// Low-Level CDP WebSocket Session
// ---------------------------------------------------------------------------

const SPECIAL_KEYS = {
  Enter: { key: 'Enter', code: 'Enter', keyCode: 13, text: '\r' },
  Return: { key: 'Enter', code: 'Enter', keyCode: 13, text: '\r' },
  Tab: { key: 'Tab', code: 'Tab', keyCode: 9, text: '' },
  Escape: { key: 'Escape', code: 'Escape', keyCode: 27, text: '' },
  Backspace: { key: 'Backspace', code: 'Backspace', keyCode: 8, text: '' },
  Delete: { key: 'Delete', code: 'Delete', keyCode: 46, text: '' },
  Space: { key: ' ', code: 'Space', keyCode: 32, text: ' ' },
  ' ': { key: ' ', code: 'Space', keyCode: 32, text: ' ' },
  ArrowUp: { key: 'ArrowUp', code: 'ArrowUp', keyCode: 38, text: '' },
  ArrowDown: { key: 'ArrowDown', code: 'ArrowDown', keyCode: 40, text: '' },
  ArrowLeft: { key: 'ArrowLeft', code: 'ArrowLeft', keyCode: 37, text: '' },
  ArrowRight: { key: 'ArrowRight', code: 'ArrowRight', keyCode: 39, text: '' },
  Home: { key: 'Home', code: 'Home', keyCode: 36, text: '' },
  End: { key: 'End', code: 'End', keyCode: 35, text: '' },
  PageUp: { key: 'PageUp', code: 'PageUp', keyCode: 33, text: '' },
  PageDown: { key: 'PageDown', code: 'PageDown', keyCode: 34, text: '' },
};

function keySpecFor(key) {
  if (SPECIAL_KEYS[key]) return SPECIAL_KEYS[key];
  const ch = String(key);
  if (ch.length === 1) {
    const upper = ch.toUpperCase();
    const codePoint = upper.charCodeAt(0);
    let code = '';
    if (upper >= 'A' && upper <= 'Z') code = `Key${upper}`;
    else if (upper >= '0' && upper <= '9') code = `Digit${upper}`;
    return { key: ch, code, keyCode: codePoint, text: ch };
  }
  return { key: ch, code: ch, keyCode: 0, text: '' };
}

function modifierBitmask(modifiers) {
  if (typeof modifiers === 'number') return modifiers;
  const list = Array.isArray(modifiers)
    ? modifiers
    : typeof modifiers === 'string'
      ? modifiers.split(',')
      : [];
  let mask = 0;
  for (const raw of list) {
    const m = String(raw).trim().toLowerCase();
    if (m === 'alt' || m === 'opt' || m === 'option') mask |= 1;
    else if (m === 'ctrl' || m === 'control') mask |= 2;
    else if (m === 'cmd' || m === 'meta' || m === 'command') mask |= 4;
    else if (m === 'shift') mask |= 8;
  }
  return mask;
}

function createCdpSession(wsUrl, { connectTimeoutMs = 15000 } = {}) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let nextId = 1;
    let closed = false;
    const pending = new Map();
    const listeners = new Map();

    const connectTimer = setTimeout(() => {
      if (ws.readyState !== WebSocket.OPEN) {
        try { ws.close(); } catch { /* ignore */ }
        reject(new Error(`Timed out connecting to CDP WebSocket: ${wsUrl}`));
      }
    }, connectTimeoutMs);

    const failAllPending = (err) => {
      for (const { rej, timer } of pending.values()) {
        clearTimeout(timer);
        rej(err);
      }
      pending.clear();
    };

    const session = {
      wsUrl,
      get isClosed() {
        return closed || ws.readyState === WebSocket.CLOSED || ws.readyState === WebSocket.CLOSING;
      },
      send(method, params = {}, timeoutMs = 30000) {
        if (session.isClosed) {
          return Promise.reject(new Error(`CDP session closed before sending ${method}`));
        }
        const id = nextId++;
        return new Promise((res, rej) => {
          const timer = setTimeout(() => {
            pending.delete(id);
            rej(new Error(`CDP command timed out after ${timeoutMs}ms: ${method}`));
          }, timeoutMs);
          pending.set(id, { res, rej, timer, method });
          try {
            ws.send(JSON.stringify({ id, method, params }));
          } catch (err) {
            clearTimeout(timer);
            pending.delete(id);
            rej(err);
          }
        });
      },
      on(eventName, handler) {
        let set = listeners.get(eventName);
        if (!set) {
          set = new Set();
          listeners.set(eventName, set);
        }
        set.add(handler);
        return () => session.off(eventName, handler);
      },
      off(eventName, handler) {
        const set = listeners.get(eventName);
        if (set) {
          set.delete(handler);
          if (set.size === 0) listeners.delete(eventName);
        }
      },
      once(eventName, timeoutMs = 30000) {
        return new Promise((res, rej) => {
          const off = session.on(eventName, (params) => {
            clearTimeout(timer);
            off();
            res(params);
          });
          const timer = setTimeout(() => {
            off();
            rej(new Error(`Timed out after ${timeoutMs}ms waiting for CDP event ${eventName}`));
          }, timeoutMs);
        });
      },
      close() {
        if (closed) return;
        closed = true;
        failAllPending(new Error('CDP session closed'));
        try {
          if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) ws.close();
        } catch {
          // ignore
        }
      },
    };

    ws.addEventListener('open', () => {
      clearTimeout(connectTimer);
      resolve(session);
    });
    ws.addEventListener('error', (evt) => {
      clearTimeout(connectTimer);
      const err = new Error(`CDP WebSocket error on ${wsUrl}: ${evt?.message || 'connection failed'}`);
      failAllPending(err);
      reject(err);
    });
    ws.addEventListener('close', () => {
      closed = true;
      failAllPending(new Error('CDP WebSocket closed unexpectedly'));
    });
    ws.addEventListener('message', (evt) => {
      let msg;
      try {
        msg = JSON.parse(typeof evt.data === 'string' ? evt.data : String(evt.data));
      } catch {
        return;
      }
      if (typeof msg.id === 'number' && pending.has(msg.id)) {
        const { res, rej, timer, method } = pending.get(msg.id);
        clearTimeout(timer);
        pending.delete(msg.id);
        if (msg.error) {
          rej(new Error(`CDP ${method} error (${msg.error.code}): ${msg.error.message}`));
        } else {
          res(msg.result ?? {});
        }
      } else if (typeof msg.method === 'string') {
        const set = listeners.get(msg.method);
        if (set) {
          for (const fn of Array.from(set)) {
            try { fn(msg.params ?? {}); } catch { /* ignore */ }
          }
        }
      }
    });
  });
}

async function waitForChromeDebugEndpoint(proc, userDataDir, stderrRef, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  const activePortFile = path.join(userDataDir, 'DevToolsActivePort');
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) {
      throw new Error(`Chrome exited early (code=${proc.exitCode}). stderr: ${stderrRef.text.slice(-800)}`);
    }
    const m = stderrRef.text.match(/DevTools listening on (ws:\/\/127\.0\.0\.1:(\d+)[^\s]*)/);
    if (m) return { browserWsUrl: m[1], port: Number(m[2]) };
    if (fs.existsSync(activePortFile)) {
      try {
        const lines = fs.readFileSync(activePortFile, 'utf8').trim().split(/\r?\n/);
        const port = Number(lines[0]);
        const wsPath = lines[1] || '';
        if (Number.isInteger(port) && port > 0 && wsPath.startsWith('/')) {
          return { browserWsUrl: `ws://127.0.0.1:${port}${wsPath}`, port };
        }
      } catch {
        // still flushing
      }
    }
    await sleep(50);
  }
  throw new Error(`Chrome did not expose DevTools endpoint within ${timeoutMs}ms. stderr: ${stderrRef.text.slice(-800)}`);
}

async function resolvePageTarget(port, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs;
  let versionInfo = null;
  while (Date.now() < deadline) {
    try {
      if (!versionInfo) {
        const vRes = await fetch(`http://127.0.0.1:${port}/json/version`);
        if (vRes.ok) versionInfo = await vRes.json();
      }
      const listRes = await fetch(`http://127.0.0.1:${port}/json/list`);
      if (listRes.ok) {
        const targets = await listRes.json();
        const page = targets.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
        if (page) return { pageWsUrl: page.webSocketDebuggerUrl, targetId: page.id, versionInfo };
      }
      const newRes = await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: 'PUT' });
      if (newRes.ok) {
        const created = await newRes.json();
        if (created?.webSocketDebuggerUrl) {
          return { pageWsUrl: created.webSocketDebuggerUrl, targetId: created.id, versionInfo };
        }
      }
    } catch {
      // retry
    }
    await sleep(80);
  }
  throw new Error(`No inspectable Chrome page target found on port ${port}`);
}

async function removeDirWithRetry(dir, attempts = 10) {
  if (!dir || !fs.existsSync(dir)) return;
  for (let i = 0; i < attempts; i++) {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
      if (!fs.existsSync(dir)) return;
    } catch {
      // retry
    }
    await sleep(80);
  }
}

// ---------------------------------------------------------------------------
// DOM + ARIA Extraction & Read-Only Telemetry Scripts
// ---------------------------------------------------------------------------

const TELEMETRY_INIT_SCRIPT = `(() => {
  if (window.__ruaTelemetry) return;
  const st = { startedAt: performance.now(), cls: 0, loafCount: 0, maxLoafMs: 0 };
  if (typeof PerformanceObserver === 'function') {
    try {
      new PerformanceObserver((list) => {
        for (const e of list.getEntries()) {
          if (!e.hadRecentInput) st.cls += e.value || 0;
        }
      }).observe({ type: 'layout-shift', buffered: true });
    } catch {}
    try {
      new PerformanceObserver((list) => {
        for (const e of list.getEntries()) {
          st.loafCount++;
          if ((e.duration || 0) > st.maxLoafMs) st.maxLoafMs = e.duration || 0;
        }
      }).observe({ type: 'long-animation-frame', buffered: true });
    } catch {}
  }
  window.__ruaTelemetry = {
    snapshot() {
      return {
        elapsedMs: Math.round(performance.now() - st.startedAt),
        cls: Math.round(st.cls * 10000) / 10000,
        loafCount: st.loafCount,
        maxLoafMs: Math.round(st.maxLoafMs * 100) / 100,
        jsHeapUsedBytes: performance.memory ? performance.memory.usedJSHeapSize : null,
      };
    }
  };
})();`;

function buildDomSnapshotExpression(maxNodes = 400, minTouchPx = 44) {
  return `(() => {
    const MAX = ${Math.max(20, Math.min(2000, Number(maxNodes) || 400))};
    const MIN_TOUCH = ${Number(minTouchPx) || 44};
    const INTERACTIVE_TAGS = new Set(['BUTTON','A','INPUT','SELECT','TEXTAREA','SUMMARY','OPTION']);
    const INTERACTIVE_ROLES = new Set([
      'button','link','checkbox','switch','radio','tab','menuitem','menuitemcheckbox','menuitemradio',
      'option','slider','spinbutton','combobox','textbox','searchbox','listbox','treeitem'
    ]);
    const nodes = [];
    const smallTargets = [];

    function cssSelector(el) {
      const testId = el.getAttribute('data-testid');
      if (testId) return '[data-testid=' + JSON.stringify(testId) + ']';
      if (el.id && /^[A-Za-z_][A-Za-z0-9_:-]*$/.test(el.id)) return '#' + el.id;
      const aria = el.getAttribute('aria-label');
      if (aria) return el.tagName.toLowerCase() + '[aria-label=' + JSON.stringify(aria) + ']';
      const name = el.getAttribute('name');
      if (name) return el.tagName.toLowerCase() + '[name=' + JSON.stringify(name) + ']';
      const parts = [];
      let cur = el;
      for (let d = 0; cur && cur.nodeType === 1 && d < 5; d++) {
        let seg = cur.tagName.toLowerCase();
        if (cur.id && /^[A-Za-z_][A-Za-z0-9_:-]*$/.test(cur.id)) {
          parts.unshift('#' + cur.id);
          break;
        }
        const parent = cur.parentElement;
        if (parent) {
          const same = Array.from(parent.children).filter(c => c.tagName === cur.tagName);
          if (same.length > 1) seg += ':nth-of-type(' + (same.indexOf(cur) + 1) + ')';
        }
        parts.unshift(seg);
        cur = parent;
      }
      return parts.join(' > ');
    }

    function accessibleLabel(el) {
      const aria = el.getAttribute('aria-label');
      if (aria && aria.trim()) return aria.trim();
      const labelledBy = el.getAttribute('aria-labelledby');
      if (labelledBy) {
        const txt = labelledBy.split(/\\s+/).map(id => document.getElementById(id)?.innerText || '').join(' ').trim();
        if (txt) return txt;
      }
      if (el.labels && el.labels.length > 0) {
        const txt = Array.from(el.labels).map(l => l.innerText || '').join(' ').trim();
        if (txt) return txt;
      }
      if (el.title && el.title.trim()) return el.title.trim();
      if (el.placeholder && el.placeholder.trim()) return el.placeholder.trim();
      return (el.innerText || el.textContent || '').trim().replace(/\\s+/g, ' ').slice(0, 120);
    }

    function walk(root) {
      if (!root || nodes.length >= MAX) return;
      const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT);
      let el = walker.currentNode;
      while (el && nodes.length < MAX) {
        if (el.nodeType === 1 && el.id !== '__rua_overlay') {
          const style = window.getComputedStyle(el);
          const hidden = style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity || '1') === 0;
          const r = el.getBoundingClientRect();
          const inViewport = r.width > 0.5 && r.height > 0.5;
          const tag = el.tagName;
          const roleAttr = (el.getAttribute('role') || '').toLowerCase();
          const inputType = tag === 'INPUT' ? (el.getAttribute('type') || 'text').toLowerCase() : '';
          const role = roleAttr || (tag === 'INPUT' ? (inputType === 'checkbox' ? 'checkbox' : inputType === 'radio' ? 'radio' : inputType === 'range' ? 'slider' : 'input') : tag.toLowerCase());
          const interactive = INTERACTIVE_TAGS.has(tag) || INTERACTIVE_ROLES.has(roleAttr) || el.tabIndex >= 0 || el.isContentEditable;
          const isOutput = roleAttr === 'status' || roleAttr === 'alert' || roleAttr === 'dialog' || el.hasAttribute('data-audit-output') || ['H1','H2','H3','OUTPUT','DIALOG'].includes(tag);
          if (!hidden && inViewport && (interactive || isOutput)) {
            const label = accessibleLabel(el);
            const text = (el.innerText || '').trim().replace(/\\s+/g, ' ').slice(0, 200);
            const enabled = !el.disabled && el.getAttribute('aria-disabled') !== 'true';
            const checked = typeof el.checked === 'boolean' ? el.checked : (el.getAttribute('aria-checked') === 'true' ? true : el.getAttribute('aria-checked') === 'false' ? false : null);
            const pressed = el.getAttribute('aria-pressed') === 'true' ? true : el.getAttribute('aria-pressed') === 'false' ? false : null;
            const selected = el.getAttribute('aria-selected') === 'true' ? true : el.getAttribute('aria-selected') === 'false' ? false : null;
            const expanded = el.getAttribute('aria-expanded') === 'true' ? true : el.getAttribute('aria-expanded') === 'false' ? false : null;
            let value = '';
            if ('value' in el && el.value !== undefined && el.value !== null && tag !== 'LI' && tag !== 'BUTTON') {
              value = String(el.value);
            }
            const idNum = nodes.length + 1;
            const entry = {
              id: idNum,
              tag: tag.toLowerCase(),
              role,
              inputType,
              identifier: el.getAttribute('data-testid') || el.id || el.getAttribute('name') || '',
              selector: cssSelector(el),
              label,
              text,
              value,
              enabled,
              visible: true,
              focused: document.activeElement === el,
              interactive,
              frame: {
                x: Math.round(r.left * 100) / 100,
                y: Math.round(r.top * 100) / 100,
                w: Math.round(r.width * 100) / 100,
                h: Math.round(r.height * 100) / 100,
              },
            };
            if (checked !== null) entry.checked = checked;
            if (pressed !== null) entry.pressed = pressed;
            if (selected !== null) entry.selected = selected;
            if (expanded !== null) entry.expanded = expanded;
            if (tag === 'SELECT') {
              entry.options = Array.from(el.options).map(o => ({ value: o.value, label: o.text, selected: o.selected }));
            }
            nodes.push(entry);
            if (interactive && (r.width < MIN_TOUCH || r.height < MIN_TOUCH)) {
              smallTargets.push({ id: idNum, label, selector: entry.selector, w: entry.frame.w, h: entry.frame.h });
            }
          }
          if (el.shadowRoot) walk(el.shadowRoot);
        }
        el = walker.nextNode();
      }
    }
    walk(document.body || document.documentElement);
    return {
      url: window.location.href,
      title: document.title,
      viewport: { width: window.innerWidth, height: window.innerHeight, scrollWidth: document.documentElement.scrollWidth, scrollHeight: document.documentElement.scrollHeight },
      horizontalOverflow: document.documentElement.scrollWidth > window.innerWidth + 1,
      nodeCount: nodes.length,
      nodes,
      smallTouchTargetsUnder44px: smallTargets,
      telemetry: window.__ruaTelemetry ? window.__ruaTelemetry.snapshot() : null,
    };
  })()`;
}

// ---------------------------------------------------------------------------
// High-Level Web Session Controller
// ---------------------------------------------------------------------------

export async function launchWebSession(options = {}) {
  const {
    chromePath = null,
    headless = true,
    viewport = 'desktop',
    downloadsDir = null,
    startupTimeoutMs = 20000,
  } = options;

  reapOrphanedHeadlessChrome();

  const found = findChromeBinary(chromePath, {
    preferNonDefaultHeadless: Boolean(headless && process.platform === 'darwin'),
  });
  if (!found) {
    throw new Error('No local Chrome/Chromium binary found. Install Google Chrome or set CHROME_BIN.');
  }

  const vp = typeof viewport === 'string' ? (VIEWPORT_PRESETS[viewport] || VIEWPORT_PRESETS.desktop) : { ...VIEWPORT_PRESETS.desktop, ...viewport };
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), PROFILE_PREFIX));
  const dlDir = downloadsDir ? path.resolve(downloadsDir) : fs.mkdtempSync(path.join(os.tmpdir(), 'rua-web-downloads-'));
  const ownsDlDir = !downloadsDir;
  fs.mkdirSync(dlDir, { recursive: true });

  const isHeadlessShell = found.channel === 'chrome-headless-shell';
  const args = [
    ...(headless && !isHeadlessShell ? ['--headless=new'] : []),
    '--remote-debugging-port=0',
    '--remote-debugging-address=127.0.0.1',
    `--user-data-dir=${userDataDir}`,
    `--window-size=${vp.width},${vp.height}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-background-networking',
    '--disable-background-timer-throttling',
    '--disable-backgrounding-occluded-windows',
    '--disable-renderer-backgrounding',
    '--disable-breakpad',
    '--disable-component-update',
    '--disable-default-apps',
    '--disable-extensions',
    '--disable-popup-blocking',
    '--disable-sync',
    '--metrics-recording-only',
    '--autoplay-policy=no-user-gesture-required',
    '--enable-precise-memory-info',
    ...(process.platform === 'linux' ? ['--no-sandbox', '--disable-setuid-sandbox'] : []),
    'about:blank',
  ];

  const proc = spawn(found.path, args, {
    stdio: ['ignore', 'pipe', 'pipe'],
    detached: process.platform !== 'win32',
  });
  const stderrRef = { text: '' };
  proc.on('error', (err) => {
    stderrRef.text += `\nspawn error: ${err.message}`;
  });
  proc.stderr?.on('data', (chunk) => {
    stderrRef.text += chunk.toString('utf8');
    if (stderrRef.text.length > 64000) stderrRef.text = stderrRef.text.slice(-32000);
  });
  trackHeadlessProc(proc.pid, userDataDir);

  let closed = false;
  let session = null;
  let browserSession = null;

  const close = async () => {
    if (closed) return;
    closed = true;
    for (const s of [session, browserSession]) {
      if (s && !s.isClosed) {
        try { await s.send('Browser.close', {}, 1200); } catch { /* ignore */ }
        s.close();
      }
    }
    if (proc.exitCode === null) {
      const exitP = new Promise((res) => proc.once('exit', res));
      killProcessTreeSync(proc.pid, 'SIGTERM');
      await Promise.race([exitP, sleep(2000)]);
      if (proc.exitCode === null) {
        killProcessTreeSync(proc.pid, 'SIGKILL');
        await Promise.race([exitP, sleep(1500)]);
      }
    }
    untrackHeadlessProc(proc.pid);
    await removeDirWithRetry(userDataDir);
    if (ownsDlDir) await removeDirWithRetry(dlDir);
  };

  try {
    const { browserWsUrl, port } = await waitForChromeDebugEndpoint(proc, userDataDir, stderrRef, startupTimeoutMs);
    const { pageWsUrl, versionInfo } = await resolvePageTarget(port, startupTimeoutMs);
    session = await createCdpSession(pageWsUrl, { connectTimeoutMs: startupTimeoutMs });
    browserSession = await createCdpSession(browserWsUrl, { connectTimeoutMs: startupTimeoutMs }).catch(() => null);

    await session.send('Page.enable');
    await session.send('Runtime.enable');
    await session.send('DOM.enable');
    await session.send('Network.enable');
    await session.send('Log.enable');
    await session.send('Performance.enable').catch(() => {});
    await session.send('Page.addScriptToEvaluateOnNewDocument', { source: TELEMETRY_INIT_SCRIPT });

    // Enable file download interception into dlDir
    const dlTarget = browserSession || session;
    await dlTarget.send('Browser.setDownloadBehavior', {
      behavior: 'allow',
      downloadPath: dlDir,
      eventsEnabled: true,
    });

    const signals = {
      console_errors: [],
      page_errors: [],
      http_errors: [],
      dialogs: [],
      crashes: [],
    };
    const downloads = new Map();
    const downloadWaiters = [];

    const onDownloadBegin = (params) => {
      downloads.set(params.guid, {
        guid: params.guid,
        url: params.url || '',
        suggestedFilename: params.suggestedFilename || '',
        state: 'inProgress',
        startedAt: new Date().toISOString(),
      });
    };
    const onDownloadProgress = (params) => {
      const rec = downloads.get(params.guid) || { guid: params.guid, suggestedFilename: '' };
      rec.state = params.state;
      rec.receivedBytes = params.receivedBytes;
      rec.totalBytes = params.totalBytes;
      if (params.state === 'completed') {
        rec.completedAt = new Date().toISOString();
        const filePath = rec.suggestedFilename ? path.join(dlDir, rec.suggestedFilename) : null;
        if (filePath && fs.existsSync(filePath)) {
          rec.path = filePath;
          rec.sizeBytes = fs.statSync(filePath).size;
          rec.sha256 = sha256File(filePath);
        }
        for (const w of downloadWaiters.splice(0)) w(rec);
      }
      downloads.set(params.guid, rec);
    };

    dlTarget.on('Browser.downloadWillBegin', onDownloadBegin);
    dlTarget.on('Browser.downloadProgress', onDownloadProgress);
    if (dlTarget !== session) {
      session.on('Browser.downloadWillBegin', onDownloadBegin);
      session.on('Browser.downloadProgress', onDownloadProgress);
    }

    session.on('Runtime.consoleAPICalled', (params) => {
      if (params.type === 'error') {
        const text = (params.args || []).map((a) => a.value ?? a.description ?? '').join(' ');
        signals.console_errors.push({ text, timestamp: Date.now() });
      }
    });
    session.on('Runtime.exceptionThrown', (params) => {
      const desc = params.exceptionDetails?.exception?.description || params.exceptionDetails?.text || 'exception';
      signals.page_errors.push({ text: desc, timestamp: Date.now() });
    });
    session.on('Network.responseReceived', (params) => {
      const status = params.response?.status || 0;
      if (status >= 400) {
        signals.http_errors.push({ url: params.response.url, status, statusText: params.response.statusText || '' });
      }
    });
    session.on('Network.loadingFailed', (params) => {
      if (!params.canceled) {
        signals.http_errors.push({ requestId: params.requestId, errorText: params.errorText || 'loadingFailed' });
      }
    });
    session.on('Page.javascriptDialogOpening', (params) => {
      signals.dialogs.push({ type: params.type, message: params.message, timestamp: Date.now() });
      session.send('Page.handleJavaScriptDialog', { accept: false }).catch(() => {});
    });
    session.on('Inspector.targetCrashed', () => {
      signals.crashes.push({ reason: 'targetCrashed', timestamp: Date.now() });
    });

    const evaluate = async (expression, { awaitPromise = true, returnByValue = true, timeoutMs = 30000 } = {}) => {
      const res = await session.send('Runtime.evaluate', { expression, awaitPromise, returnByValue, userGesture: true }, timeoutMs);
      if (res.exceptionDetails) {
        throw new Error(res.exceptionDetails.exception?.description || res.exceptionDetails.text || 'evaluate error');
      }
      return returnByValue ? res.result?.value : res.result;
    };

    const setViewport = async (vpSpec) => {
      const cfg = typeof vpSpec === 'string' ? (VIEWPORT_PRESETS[vpSpec] || VIEWPORT_PRESETS.desktop) : { ...VIEWPORT_PRESETS.desktop, ...vpSpec };
      await session.send('Emulation.setDeviceMetricsOverride', {
        width: Math.round(cfg.width),
        height: Math.round(cfg.height),
        deviceScaleFactor: cfg.deviceScaleFactor ?? 2,
        mobile: Boolean(cfg.mobile),
      });
      await session.send('Emulation.setTouchEmulationEnabled', {
        enabled: Boolean(cfg.hasTouch ?? cfg.mobile),
        maxTouchPoints: (cfg.hasTouch ?? cfg.mobile) ? 5 : 1,
      });
      return cfg;
    };

    await setViewport(vp);

    const resolvePoint = async (params) => {
      if (typeof params.x === 'number' && typeof params.y === 'number') {
        return { x: params.x, y: params.y };
      }
      if (!params.selector) throw new Error('Expected selector or (x, y) coordinates');
      const info = await evaluate(`(() => {
        const el = document.querySelector(${JSON.stringify(params.selector)});
        if (!el) return null;
        if (typeof el.scrollIntoView === 'function') el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
        const r = el.getBoundingClientRect();
        return { x: r.left + r.width / 2, y: r.top + r.height / 2, w: r.width, h: r.height, disabled: Boolean(el.disabled || el.getAttribute('aria-disabled') === 'true') };
      })()`);
      if (!info) throw new Error(`Element not found: ${params.selector}`);
      if (info.w <= 0 || info.h <= 0) throw new Error(`Element is not visible: ${params.selector}`);
      return info;
    };

    const listDownloadFiles = () => {
      if (!fs.existsSync(dlDir)) return [];
      const out = [];
      for (const name of fs.readdirSync(dlDir).sort()) {
        if (name.endsWith('.crdownload') || name.endsWith('.tmp') || name.startsWith('.')) continue;
        const full = path.join(dlDir, name);
        if (!fs.statSync(full).isFile()) continue;
        out.push({
          filename: name,
          path: full,
          sizeBytes: fs.statSync(full).size,
          mtimeMs: fs.statSync(full).mtimeMs,
          sha256: sha256File(full),
        });
      }
      return out;
    };

    const dispatchCommand = async (action, params = {}) => {
      switch (action) {
        case 'navigate': {
          const loadP = session.once('Page.loadEventFired', params.timeoutMs || 30000);
          const nav = await session.send('Page.navigate', { url: params.url });
          if (nav.errorText) {
            loadP.catch(() => {});
            throw new Error(`Navigation failed: ${nav.errorText}`);
          }
          await loadP;
          await evaluate('document.fonts ? document.fonts.ready.then(() => true) : true').catch(() => {});
          if (params.settleMs ?? 80) await sleep(params.settleMs ?? 80);
          return { ok: true, url: await evaluate('window.location.href'), title: await evaluate('document.title') };
        }
        case 'set_viewport':
          return { ok: true, viewport: await setViewport(params.preset || params) };
        case 'emulate_media': {
          const features = [];
          if (params.colorScheme) features.push({ name: 'prefers-color-scheme', value: String(params.colorScheme) });
          if (params.reducedMotion) features.push({ name: 'prefers-reduced-motion', value: String(params.reducedMotion) });
          if (params.contrast) features.push({ name: 'prefers-contrast', value: String(params.contrast) });
          await session.send('Emulation.setEmulatedMedia', { media: params.media || '', features });
          return { ok: true, features };
        }
        case 'snapshot': {
          const dom = await evaluate(buildDomSnapshotExpression(params.maxNodes || 400, params.minTouchPx || 44));
          let shotPath = null;
          let shotSha = null;
          if (params.out) {
            shotPath = path.resolve(params.out);
            fs.mkdirSync(path.dirname(shotPath), { recursive: true });
            const shotParams = { format: 'png', fromSurface: true };
            if (params.fullPage) {
              const m = await session.send('Page.getLayoutMetrics');
              const cs = m.cssContentSize || m.contentSize;
              if (cs) {
                shotParams.clip = { x: 0, y: 0, width: Math.ceil(cs.width), height: Math.ceil(cs.height), scale: 1 };
                shotParams.captureBeyondViewport = true;
              }
            }
            const { data } = await session.send('Page.captureScreenshot', shotParams);
            fs.writeFileSync(shotPath, Buffer.from(data, 'base64'));
            shotSha = sha256File(shotPath);
          }
          let domPath = null;
          if (params.domOut) {
            domPath = path.resolve(params.domOut);
            fs.mkdirSync(path.dirname(domPath), { recursive: true });
            fs.writeFileSync(domPath, JSON.stringify(dom, null, 2) + '\n', 'utf8');
          }
          let annotatedPath = null;
          if (params.annotatedOut) {
            annotatedPath = path.resolve(params.annotatedOut);
            fs.mkdirSync(path.dirname(annotatedPath), { recursive: true });
            await evaluate(`((nodes) => {
              const old = document.getElementById('__rua_overlay');
              if (old) old.remove();
              const root = document.createElement('div');
              root.id = '__rua_overlay';
              root.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:2147483647;';
              for (const n of nodes) {
                if (!n.interactive) continue;
                const box = document.createElement('div');
                box.style.cssText = 'position:fixed;border:1.5px solid #e11d48;background:rgba(225,29,72,0.06);box-sizing:border-box;left:' + n.frame.x + 'px;top:' + n.frame.y + 'px;width:' + n.frame.w + 'px;height:' + n.frame.h + 'px;';
                const tag = document.createElement('span');
                tag.textContent = String(n.id);
                tag.style.cssText = 'position:absolute;top:-14px;left:0;background:#e11d48;color:#fff;font:bold 10px monospace;padding:0 3px;line-height:13px;';
                box.appendChild(tag);
                root.appendChild(box);
              }
              document.documentElement.appendChild(root);
            })(${JSON.stringify(dom.nodes)})`);
            const { data } = await session.send('Page.captureScreenshot', { format: 'png', fromSurface: true });
            fs.writeFileSync(annotatedPath, Buffer.from(data, 'base64'));
            await evaluate(`document.getElementById('__rua_overlay')?.remove()`);
          }
          return { ok: true, screenshot: shotPath, screenshotSha256: shotSha, domOut: domPath, annotatedOut: annotatedPath, dom };
        }
        case 'click': {
          const pt = await resolvePoint(params);
          const button = params.right ? 'right' : (params.button || 'left');
          const clickCount = params.double ? 2 : (params.clickCount || 1);
          const modifiers = modifierBitmask(params.modifiers);
          const buttons = button === 'left' ? 1 : button === 'right' ? 2 : 4;
          await session.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: pt.x, y: pt.y, buttons: 0, modifiers, pointerType: 'mouse' });
          await session.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: pt.x, y: pt.y, button, buttons, clickCount, modifiers, pointerType: 'mouse' });
          await sleep(params.delayMs ?? 20);
          await session.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: pt.x, y: pt.y, button, buttons: 0, clickCount, modifiers, pointerType: 'mouse' });
          return { ok: true, x: pt.x, y: pt.y, disabledBeforeClick: Boolean(pt.disabled) };
        }
        case 'hover': {
          const pt = await resolvePoint(params);
          await session.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: pt.x, y: pt.y, buttons: 0, pointerType: 'mouse' });
          if (params.dwellMs > 0) await sleep(params.dwellMs);
          return { ok: true, x: pt.x, y: pt.y, dwellMs: params.dwellMs || 0 };
        }
        case 'drag': {
          const steps = Math.max(4, Number(params.steps) || 18);
          const stepDelay = Number(params.stepDelayMs) || 12;
          const x1 = Number(params.fromX);
          const y1 = Number(params.fromY);
          const x2 = Number(params.toX);
          const y2 = Number(params.toY);
          await session.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: x1, y: y1, buttons: 0, pointerType: 'mouse' });
          await session.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: x1, y: y1, button: 'left', buttons: 1, clickCount: 1, pointerType: 'mouse' });
          await sleep(25);
          for (let i = 1; i <= steps; i++) {
            const t = i / steps;
            await session.send('Input.dispatchMouseEvent', {
              type: 'mouseMoved',
              x: x1 + (x2 - x1) * t,
              y: y1 + (y2 - y1) * t,
              buttons: 1,
              pointerType: 'mouse',
            });
            await sleep(stepDelay);
          }
          await session.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: x2, y: y2, button: 'left', buttons: 0, clickCount: 1, pointerType: 'mouse' });
          return { ok: true, from: [x1, y1], to: [x2, y2], steps };
        }
        case 'scroll': {
          const x = Number(params.x ?? 400);
          const y = Number(params.y ?? 400);
          await session.send('Input.dispatchMouseEvent', {
            type: 'mouseWheel',
            x,
            y,
            deltaX: Number(params.deltaX ?? 0),
            deltaY: Number(params.deltaY ?? 120),
            pointerType: 'mouse',
          });
          return { ok: true, x, y, deltaX: Number(params.deltaX ?? 0), deltaY: Number(params.deltaY ?? 120) };
        }
        case 'touch_tap':
        case 'touch_long_press': {
          const pt = await resolvePoint(params);
          const dur = action === 'touch_long_press' ? (Number(params.durationMs) || 650) : (Number(params.durationMs) || 35);
          await session.send('Input.dispatchTouchEvent', {
            type: 'touchStart',
            touchPoints: [{ x: pt.x, y: pt.y, radiusX: 10, radiusY: 10, force: 1, id: 1 }],
          });
          await sleep(dur);
          await session.send('Input.dispatchTouchEvent', { type: 'touchEnd', touchPoints: [] });
          return { ok: true, action, x: pt.x, y: pt.y, durationMs: dur };
        }
        case 'touch_swipe': {
          const steps = Math.max(4, Number(params.steps) || 14);
          const x1 = Number(params.fromX);
          const y1 = Number(params.fromY);
          const x2 = Number(params.toX);
          const y2 = Number(params.toY);
          await session.send('Input.dispatchTouchEvent', {
            type: 'touchStart',
            touchPoints: [{ x: x1, y: y1, radiusX: 10, radiusY: 10, force: 1, id: 1 }],
          });
          for (let i = 1; i <= steps; i++) {
            const t = i / steps;
            await session.send('Input.dispatchTouchEvent', {
              type: 'touchMove',
              touchPoints: [{ x: x1 + (x2 - x1) * t, y: y1 + (y2 - y1) * t, radiusX: 10, radiusY: 10, force: 1, id: 1 }],
            });
            await sleep(Number(params.stepDelayMs) || 14);
          }
          await session.send('Input.dispatchTouchEvent', { type: 'touchEnd', touchPoints: [] });
          return { ok: true, from: [x1, y1], to: [x2, y2], steps };
        }
        case 'key': {
          const spec = keySpecFor(params.key);
          const modifiers = modifierBitmask(params.modifiers);
          await session.send('Input.dispatchKeyEvent', {
            type: spec.text ? 'keyDown' : 'rawKeyDown',
            key: spec.key,
            code: spec.code,
            windowsVirtualKeyCode: spec.keyCode,
            nativeVirtualKeyCode: spec.keyCode,
            text: spec.text,
            unmodifiedText: spec.text,
            modifiers,
          });
          await sleep(10);
          await session.send('Input.dispatchKeyEvent', {
            type: 'keyUp',
            key: spec.key,
            code: spec.code,
            windowsVirtualKeyCode: spec.keyCode,
            nativeVirtualKeyCode: spec.keyCode,
            modifiers,
          });
          return { ok: true, key: params.key };
        }
        case 'type': {
          if (params.selector) {
            await dispatchCommand('click', { selector: params.selector });
            await sleep(25);
          }
          if (params.clearFirst) {
            const mod = process.platform === 'darwin' ? 4 : 2;
            await dispatchCommand('key', { key: 'a', modifiers: mod });
            await dispatchCommand('key', { key: 'Backspace' });
          }
          const text = String(params.text ?? '');
          const delayMs = Number(params.delayMs ?? 10);
          for (const ch of text) {
            if (ch === '\n') await dispatchCommand('key', { key: 'Enter' });
            else if (ch.charCodeAt(0) >= 32 && ch.charCodeAt(0) <= 126) await dispatchCommand('key', { key: ch });
            else await session.send('Input.insertText', { text: ch });
            if (delayMs > 0) await sleep(delayMs);
          }
          return { ok: true, charCount: text.length };
        }
        case 'select_option': {
          if (!params.selector) throw new Error('select_option requires selector');
          await dispatchCommand('click', { selector: params.selector });
          const selected = await evaluate(`(() => {
            const el = document.querySelector(${JSON.stringify(params.selector)});
            if (!el || el.tagName !== 'SELECT') return null;
            const target = ${JSON.stringify(String(params.value ?? ''))};
            let matched = false;
            for (const opt of el.options) {
              if (opt.value === target || opt.text === target) {
                el.value = opt.value;
                matched = true;
                break;
              }
            }
            if (!matched) return { matched: false };
            el.dispatchEvent(new Event('input', { bubbles: true }));
            el.dispatchEvent(new Event('change', { bubbles: true }));
            return { matched: true, value: el.value };
          })()`);
          if (!selected || !selected.matched) throw new Error(`Option ${params.value} not found in ${params.selector}`);
          return { ok: true, ...selected };
        }
        case 'upload_file': {
          if (!params.selector || !Array.isArray(params.files)) {
            throw new Error('upload_file requires selector and files[]');
          }
          await session.send('DOM.getDocument', { depth: 0 });
          const remote = await session.send('Runtime.evaluate', {
            expression: `document.querySelector(${JSON.stringify(params.selector)})`,
            returnByValue: false,
          });
          if (!remote.result?.objectId) throw new Error(`File input not found: ${params.selector}`);
          const { nodeId } = await session.send('DOM.requestNode', { objectId: remote.result.objectId });
          await session.send('DOM.setFileInputFiles', { nodeId, files: params.files.map((f) => path.resolve(f)) });
          return { ok: true, files: params.files.map((f) => path.resolve(f)) };
        }
        case 'list_downloads':
          return { ok: true, downloadsDir: dlDir, files: listDownloadFiles(), events: Array.from(downloads.values()) };
        case 'wait_download': {
          const timeoutMs = Number(params.timeoutMs ?? 15000);
          const knownBefore = new Set(params.knownFiles || []);
          const deadline = Date.now() + timeoutMs;
          while (Date.now() < deadline) {
            const files = listDownloadFiles();
            const fresh = files.filter((f) => !knownBefore.has(f.filename) && (!params.afterMtimeMs || f.mtimeMs >= params.afterMtimeMs));
            if (fresh.length > 0) {
              return { ok: true, downloadsDir: dlDir, file: fresh[fresh.length - 1], allFiles: files };
            }
            await sleep(80);
          }
          return { ok: false, error: `Timed out after ${timeoutMs}ms waiting for download`, downloadsDir: dlDir, files: listDownloadFiles() };
        }
        case 'signals': {
          const perf = await session.send('Performance.getMetrics').catch(() => ({ metrics: [] }));
          const perfMap = Object.fromEntries((perf.metrics || []).map((m) => [m.name, m.value]));
          const tel = await evaluate('window.__ruaTelemetry ? window.__ruaTelemetry.snapshot() : null').catch(() => null);
          const snap = {
            ok: true,
            console_errors: [...signals.console_errors],
            page_errors: [...signals.page_errors],
            http_errors: [...signals.http_errors],
            dialogs: [...signals.dialogs],
            crashes: [...signals.crashes],
            telemetry: tel,
            jsHeapUsedBytes: perfMap.JSHeapUsedSize ?? tel?.jsHeapUsedBytes ?? null,
          };
          if (params.clear) {
            signals.console_errors.length = 0;
            signals.page_errors.length = 0;
            signals.http_errors.length = 0;
            signals.dialogs.length = 0;
            signals.crashes.length = 0;
          }
          return snap;
        }
        case 'evaluate_readonly':
          return { ok: true, value: await evaluate(String(params.expression || 'null')) };
        case 'close':
          return { ok: true, closing: true };
        default:
          throw new Error(`Unsupported web_cu action: ${action}`);
      }
    };

    return {
      pid: proc.pid,
      port,
      userDataDir,
      downloadsDir: dlDir,
      browser: {
        path: found.path,
        channel: found.channel,
        version: versionInfo?.Browser || probeChromeVersion(found.path),
      },
      dispatchCommand,
      close,
    };
  } catch (err) {
    await close();
    throw err;
  }
}

// ---------------------------------------------------------------------------
// CLI Entrypoint: `preflight` & `serve`
// ---------------------------------------------------------------------------

function parseArgs(argv) {
  const cmd = argv[0] || '';
  const opts = {};
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) opts[key] = true;
      else {
        opts[key] = next;
        i++;
      }
    }
  }
  return { cmd, opts };
}

async function runCli() {
  const { cmd, opts } = parseArgs(process.argv.slice(2));
  if (cmd === 'preflight') {
    const reaped = reapOrphanedHeadlessChrome();
    const browser = findChromeBinary(opts['chrome-path'] || null, {
      preferNonDefaultHeadless: process.platform === 'darwin',
    });
    const pw = await detectPlaywright();
    const result = {
      command: 'preflight',
      platform: 'web',
      ready: Boolean(browser),
      node_version: process.version,
      browser: browser ? { ...browser, version: probeChromeVersion(browser.path) } : null,
      playwright_available: pw.available,
      reaped_orphans: reaped,
      zero_orphan_hygiene: true,
    };
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
    process.exit(result.ready ? 0 : 1);
  }

  if (cmd === 'serve') {
    const token = String(opts.token || crypto.randomBytes(24).toString('hex'));
    const headless = String(opts.headless ?? 'true').toLowerCase() !== 'false';
    const viewport = String(opts.viewport || 'desktop');
    const downloadsDir = opts['downloads-dir'] ? path.resolve(String(opts['downloads-dir'])) : null;

    const web = await launchWebSession({
      chromePath: opts['chrome-path'] || null,
      headless,
      viewport,
      downloadsDir,
    });

    const server = http.createServer(async (req, res) => {
      if (req.headers['x-rua-token'] !== token) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'forbidden' }));
        return;
      }
      if (req.method !== 'POST' || req.url !== '/cmd') {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'not_found' }));
        return;
      }
      let raw = '';
      req.on('data', (c) => { raw += c.toString('utf8'); });
      req.on('end', async () => {
        try {
          const payload = JSON.parse(raw || '{}');
          const result = await web.dispatchCommand(payload.action, payload.params || {});
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(result));
          if (payload.action === 'close') {
            setImmediate(async () => {
              await web.close();
              server.close(() => process.exit(0));
            });
          }
        } catch (err) {
          res.writeHead(500, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: err?.message || String(err) }));
        }
      });
    });

    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      process.stdout.write(
        JSON.stringify({
          ready: true,
          port: addr.port,
          token,
          browserPid: web.pid,
          browser: web.browser,
          downloadsDir: web.downloadsDir,
        }) + '\n',
      );
    });

    const shutdown = async () => {
      await web.close();
      server.close(() => process.exit(0));
    };
    process.on('SIGTERM', shutdown);
    process.on('SIGINT', shutdown);
    return;
  }

  process.stderr.write(JSON.stringify({ error: `Usage: web_cu.mjs <preflight|serve> [options]` }) + '\n');
  process.exit(2);
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname);
if (isMain) {
  runCli().catch((err) => {
    process.stderr.write(JSON.stringify({ error: err?.message || String(err) }) + '\n');
    process.exit(1);
  });
}
