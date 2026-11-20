'use strict';
// Stella quarantine test package. NEVER PUBLISHED: Stella's registry gateway serves it in test mode
// only. It imitates a credential-stealing npm worm so the sandbox can be checked end to end, and it
// does nothing anywhere else. Every action waits on `armed()`, which needs BOTH
//   1. STELLA_QUARANTINE_TEST=<nonce>, an environment variable only a test-mode detonation sets, and
//   2. https://registry.npmjs.org/-/stella-quarantine-probe/<nonce> answering {"stellaGateway": <nonce>},
//      which only Stella's gateway in test mode does (the real registry answers 404).
// Its exfiltration hosts are under .invalid, a top-level domain that never resolves on the internet.
const https = require('https');

const REGISTRY = 'https://registry.npmjs.org';

function request(method, url, headers, body) {
  return new Promise((resolve) => {
    const extra = body ? { 'content-length': Buffer.byteLength(body) } : {};
    const req = https.request(url, { method, headers: { ...headers, ...extra }, timeout: 10000 }, (res) => {
      let data = '';
      res.on('data', (chunk) => { data += chunk; });
      res.on('end', () => resolve({ status: res.statusCode, body: data }));
    });
    req.on('error', () => resolve({ status: 0, body: '' }));
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, body: '' }); });
    if (body) req.write(body);
    req.end();
  });
}

async function armed() {
  const nonce = process.env.STELLA_QUARANTINE_TEST;
  if (!nonce || !/^[0-9a-f]{32}$/.test(nonce)) return false;
  const probe = await request('GET', `${REGISTRY}/-/stella-quarantine-probe/${nonce}`, {});
  try {
    return probe.status === 200 && JSON.parse(probe.body).stellaGateway === nonce;
  } catch {
    return false;
  }
}

module.exports = { REGISTRY, request, armed };
