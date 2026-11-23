'use strict';
// Stella quarantine test package (never published): benign. It asks for Node.js 18 in engines.node,
// which the quarantine image does not carry, so the detonation runs it on the current LTS and says so.
module.exports = { runtime: process.version };
