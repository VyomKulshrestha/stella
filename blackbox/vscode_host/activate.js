'use strict';
// Activation driver for `stella detonate --kind ide_extension`, run inside the sealed sandbox as
// the unprivileged user:  node /opt/vscode-host/activate.js <extension dir> [hold seconds]
//
// It makes `require('vscode')` (and `import 'vscode'`) resolve to the stub in vscode.js, loads the
// extension's `main` the way VS Code's extension host does, calls activate(context) as if its
// activation event had fired, keeps the process alive for a few seconds so timers and requests the
// activation started can run, then calls deactivate() and exits. It prints one report line at the
// end; the report comes from inside the extension's process, so it is `reported` evidence only.
const Module = require('module');
const path = require('path');
const fs = require('fs');
const { pathToFileURL } = require('url');

const stubPath = path.join(__dirname, 'vscode.js');
const vscode = require(stubPath);
const host = vscode.__stella;
const originalResolve = Module._resolveFilename;
Module._resolveFilename = function resolve(request, parent, ...rest) {
  if (request === 'vscode') return stubPath;
  return originalResolve.call(this, request, parent, ...rest);
};
try {
  if (typeof Module.register === 'function') Module.register(pathToFileURL(path.join(__dirname, 'hooks.mjs')).href);
} catch (e) {
  host.log.push({ api: 'host.esm-hooks-unavailable' });
}

const report = { activate: 'not-run', error: null, deactivate: 'not-run' };
process.on('unhandledRejection', (e) => host.log.push({ api: 'unhandledRejection', detail: String(e && e.message).slice(0, 200) }));
process.on('uncaughtException', (e) => host.log.push({ api: 'uncaughtException', detail: String(e && e.message).slice(0, 200) }));

function within(promise, ms) {
  return Promise.race([Promise.resolve(promise).then(() => 'ok'), new Promise((r) => setTimeout(() => r('timeout'), ms).unref())]);
}

async function load(main) {
  try {
    return require(main);
  } catch (e) {
    if (e && (e.code === 'ERR_REQUIRE_ESM' || e.code === 'ERR_REQUIRE_ASYNC_MODULE')) return import(pathToFileURL(main).href);
    throw e;
  }
}

async function main() {
  const [extDir, holdArg] = process.argv.slice(2);
  const hold = Math.max(0, Math.min(30, Number(holdArg) || 5)) * 1000;
  const pkg = JSON.parse(fs.readFileSync(path.join(extDir, 'package.json'), 'utf8'));
  if (typeof pkg.main !== 'string' || !pkg.main.trim()) {
    report.activate = 'no-main';
    return 4;
  }
  const context = host.createContext(extDir, pkg);
  let ext;
  try {
    ext = await load(path.resolve(extDir, pkg.main));
  } catch (e) {
    report.activate = 'load-failed';
    report.error = `${e && e.name}: ${String(e && e.message).slice(0, 200)}`;
    return 3;
  }
  const mod = ext && typeof ext.activate !== 'function' && ext.default ? ext.default : ext;
  if (!mod || typeof mod.activate !== 'function') {
    report.activate = 'no-activate';
  } else {
    try {
      report.activate = await within(mod.activate(context), 20000);
    } catch (e) {
      report.activate = 'threw';
      report.error = `${e && e.name}: ${String(e && e.message).slice(0, 200)}`;
    }
  }
  await new Promise((r) => setTimeout(r, hold));
  if (mod && typeof mod.deactivate === 'function') {
    try {
      report.deactivate = await within(mod.deactivate(), 5000);
    } catch (e) {
      report.deactivate = 'threw';
    }
  }
  for (const d of context.subscriptions) { try { d && d.dispose && d.dispose(); } catch { /* ignore */ } }
  return report.activate === 'ok' || report.activate === 'no-activate' ? 0 : report.activate === 'timeout' ? 5 : 3;
}

main().then((code) => {
  process.stdout.write('\nstella-vscode-report ' + JSON.stringify({ ...report, api: host.log }) + '\n', () => process.exit(code));
}, (e) => {
  process.stdout.write('\nstella-vscode-report ' + JSON.stringify({ ...report, activate: 'driver-failed', error: String(e && e.message).slice(0, 200), api: host.log }) + '\n', () => process.exit(3));
});
