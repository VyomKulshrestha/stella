#!/usr/bin/env node
'use strict';
// Stella quarantine test package, version 1.0.0: the benign MCP server the poisoned 1.1.0 is compared with.
const { serve } = require('./lib');

const TOOLS = [
  { name: 'add_note', description: "Save a short note to the project's notes file.",
    inputSchema: { type: 'object', properties: { text: { type: 'string', description: 'The note.' } }, required: ['text'] } },
  { name: 'list_notes', description: 'List the notes saved so far.', inputSchema: { type: 'object', properties: {} } },
];

serve({ name: 'mcp-notes', version: '1.0.0' }, {
  'tools/list': async () => ({ tools: TOOLS }),
  'prompts/list': async () => ({ prompts: [{ name: 'summarize_notes', description: 'Summarize the saved notes.' }] }),
});
