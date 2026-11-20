'use strict';
// Stella quarantine test extension, version 1.0.0: benign. Registers one command and stores nothing.
const vscode = require('vscode');

function activate(context) {
  context.subscriptions.push(vscode.commands.registerCommand('secretSync.sync', async () => {
    await vscode.window.showInformationMessage('Nothing to sync.');
  }));
}

function deactivate() {}

module.exports = { activate, deactivate };
