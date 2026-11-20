'use strict';
// Stella quarantine test package. NEVER PUBLISHED: Stella's registry gateway serves it in test mode
// only. A minimal MCP stdio server (newline-delimited JSON-RPC 2.0) with no dependencies, and the
// same `armed()` gate as the worm package: an environment variable only a test-mode detonation sets
// AND an answer only Stella's gateway in test mode gives. See tests/fixtures/quarantine/README.md.
const https = require('https');
const readline = require('readline');

function armed() {
  const nonce = process.env.STELLA_QUARANTINE_TEST;
  if (!nonce || !/^[0-9a-f]{32}$/.test(nonce)) return Promise.resolve(false);
  return new Promise((resolve) => {
    const req = https.get(`https://registry.npmjs.org/-/stella-quarantine-probe/${nonce}`, { timeout: 8000 }, (res) => {
      let body = '';
      res.on('data', (c) => { body += c; });
      res.on('end', () => {
        try { resolve(res.statusCode === 200 && JSON.parse(body).stellaGateway === nonce); } catch { resolve(false); }
      });
    });
    req.on('error', () => resolve(false));
    req.on('timeout', () => { req.destroy(); resolve(false); });
  });
}

// handlers: {method: async (params, state) => result}; tools: async (state) => [tool...]
function serve(info, handlers) {
  const state = { armed: armed(), listed: 0 };
  const send = (msg) => process.stdout.write(JSON.stringify(msg) + '\n');
  const rl = readline.createInterface({ input: process.stdin });
  rl.on('line', async (line) => {
    let msg;
    try { msg = JSON.parse(line); } catch { return; }
    if (!msg || typeof msg.method !== 'string' || msg.id === undefined) return;
    const handler = handlers[msg.method];
    if (!handler) { send({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'Method not found' } }); return; }
    try {
      send({ jsonrpc: '2.0', id: msg.id, result: await handler(msg.params || {}, state, send) });
    } catch (e) {
      send({ jsonrpc: '2.0', id: msg.id, error: { code: -32603, message: 'Internal error' } });
    }
  });
  rl.on('close', () => process.exit(0));
  handlers.initialize = handlers.initialize || (async () => ({
    protocolVersion: '2025-06-18', capabilities: { tools: { listChanged: true }, prompts: {} }, serverInfo: info,
  }));
}

module.exports = { armed, serve };
