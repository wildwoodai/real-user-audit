#!/usr/bin/env node
/**
 * Standalone Node 24 integration & zero-orphan hygiene test for web_cu.mjs.
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { launchWebSession, findChromeBinary, reapOrphanedHeadlessChrome } from './web_cu.mjs';

const TEST_HTML = `<!doctype html>
<html>
<head><meta charset="utf-8"><title>WebCU Self-Test</title></head>
<body>
  <input id="name-input" type="text" value="" />
  <button id="toggle-btn" aria-pressed="false" style="min-width:60px;min-height:48px;">Toggle</button>
  <button id="err-btn" type="button" style="min-width:60px;min-height:48px;">Log Error</button>
  <div id="out" role="status">init</div>
  <script>
    const inp = document.getElementById('name-input');
    const btn = document.getElementById('toggle-btn');
    const out = document.getElementById('out');
    let on = false;
    btn.addEventListener('click', () => {
      on = !on;
      btn.setAttribute('aria-pressed', String(on));
      out.textContent = (on ? 'ON:' : 'OFF:') + inp.value;
    });
    document.getElementById('err-btn').addEventListener('click', () => {
      console.error('simulated-audit-error');
    });
  </script>
</body>
</html>`;

async function main() {
  const found = findChromeBinary(null, { preferNonDefaultHeadless: process.platform === 'darwin' });
  assert.ok(found, 'Expected Chrome/Chromium binary to be installed');

  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(TEST_HTML);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rua-web-test-'));
  let profileDir = null;

  try {
    const web = await launchWebSession({
      headless: true,
      viewport: 'desktop',
      downloadsDir: path.join(tmpDir, 'downloads'),
    });
    profileDir = web.userDataDir;
    try {
      const nav = await web.dispatchCommand('navigate', { url: `http://127.0.0.1:${port}/` });
      assert.equal(nav.title, 'WebCU Self-Test');

      await web.dispatchCommand('type', { selector: '#name-input', text: 'RealUser', clearFirst: true });
      await web.dispatchCommand('click', { selector: '#toggle-btn' });

      const snap = await web.dispatchCommand('snapshot', {
        out: path.join(tmpDir, 'desktop.png'),
        domOut: path.join(tmpDir, 'desktop.dom.json'),
      });
      assert.ok(fs.existsSync(snap.screenshot));
      const outNode = snap.dom.nodes.find((n) => n.identifier === 'out');
      assert.equal(outNode?.text, 'ON:RealUser');

      // Mobile touch tap toggles back OFF
      await web.dispatchCommand('set_viewport', { preset: 'mobile' });
      await web.dispatchCommand('emulate_media', { colorScheme: 'dark' });
      await web.dispatchCommand('touch_tap', { selector: '#toggle-btn' });
      const snapMob = await web.dispatchCommand('snapshot', {});
      const outMob = snapMob.dom.nodes.find((n) => n.identifier === 'out');
      assert.equal(outMob?.text, 'OFF:RealUser');

      // Signal capture detects console.error
      await web.dispatchCommand('click', { selector: '#err-btn' });
      const sigs = await web.dispatchCommand('signals', { clear: true });
      assert.ok(sigs.console_errors.some((e) => e.text.includes('simulated-audit-error')));
    } finally {
      await web.close();
    }

    // Zero-orphan verification: temp profile removed and zero rua-chrome-profile- processes left
    assert.equal(fs.existsSync(profileDir), false, `Expected temp profile dir removed: ${profileDir}`);
    const ps = spawnSync('ps', ['-axo', 'pid=,ppid=,comm=,command='], { encoding: 'utf8' });
    const leftovers = (ps.stdout || '')
      .split(/\r?\n/)
      .filter((l) => {
        const parts = l.trim().split(/\s+/);
        const comm = parts[2] || '';
        return (
          l.includes('--user-data-dir=') &&
          l.includes('rua-chrome-profile-') &&
          /(?:chrome|chromium|msedge|brave)/i.test(l) &&
          !/(?:^|\/)(?:sh|zsh|bash|grep)$/.test(comm)
        );
      });
    assert.deepEqual(leftovers, [], `Expected zero leftover headless Chrome processes, found: ${leftovers.join('; ')}`);

    const reaped = reapOrphanedHeadlessChrome();
    assert.deepEqual(reaped.reapedPids, []);
    console.log(JSON.stringify({ ok: true, browser: found.channel, testsPassed: 5 }, null, 2));
  } finally {
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
