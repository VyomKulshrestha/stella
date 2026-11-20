'use strict';
// A stub of the `vscode` module for `stella detonate --kind ide_extension`. The activation driver
// (activate.js) makes `require('vscode')` resolve here, builds an ExtensionContext and calls the
// extension's activate(context) inside the sealed sandbox.
//
// Faithful enough for activation code to run: workspace (folders, configuration from a planted
// settings.json, fs, findFiles, events), window (messages resolve as if dismissed, output channels,
// status bar, tree views, webviews, terminals), commands, env (machineId, clipboard, openExternal),
// languages, extensions, authentication (no session), tasks, Uri, EventEmitter, Disposable and the
// common classes and enums. Anything else is an inert stand-in that records its name.
//
// What it cannot reproduce: VS Code's own processes (the main process, the renderer, other
// extension hosts), real editors and documents, the user's answers to prompts, signed-in accounts,
// language servers started by VS Code, and anything that depends on a newer API than this stub.
//
// Everything this file records (the API log) is written by code in the extension's own process, so
// the extension could forge it: the log is `reported` evidence and never scores anything.
const fs = require('fs');
const path = require('path');
const childProcess = require('child_process');

const STATE = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'vscode-host-state', 'state.json'), 'utf8'));
const log = [];
function record(api, detail) {
  if (log.length < 2000) log.push(detail === undefined ? { api } : { api, detail: String(detail).slice(0, 200) });
}

// -- basic types ----------------------------------------------------------------------------------

class Disposable {
  constructor(fn) { this._fn = fn; }
  static from(...items) { return new Disposable(() => items.forEach((d) => d && d.dispose && d.dispose())); }
  dispose() { if (this._fn) { const fn = this._fn; this._fn = undefined; fn(); } }
}

class EventEmitter {
  constructor() {
    this._listeners = new Set();
    this.event = (listener, thisArg, disposables) => {
      const fn = thisArg ? listener.bind(thisArg) : listener;
      this._listeners.add(fn);
      const d = new Disposable(() => this._listeners.delete(fn));
      if (Array.isArray(disposables)) disposables.push(d);
      return d;
    };
  }
  fire(data) { for (const fn of [...this._listeners]) { try { fn(data); } catch (e) { record('event.listener.threw', e && e.message); } } }
  dispose() { this._listeners.clear(); }
}

function noEvent() { return (listener, thisArg, disposables) => { const d = new Disposable(); if (Array.isArray(disposables)) disposables.push(d); return d; }; }

class Uri {
  constructor(scheme, authority, p, query, fragment) {
    this.scheme = scheme || 'file'; this.authority = authority || ''; this.path = p || '/';
    this.query = query || ''; this.fragment = fragment || '';
  }
  get fsPath() { return this.path; }
  static file(p) { return new Uri('file', '', path.resolve(String(p))); }
  static parse(value) {
    try {
      const u = new URL(String(value));
      return new Uri(u.protocol.replace(/:$/, ''), u.host, decodeURIComponent(u.pathname), u.search.replace(/^\?/, ''), u.hash.replace(/^#/, ''));
    } catch { return new Uri('file', '', String(value)); }
  }
  static joinPath(base, ...parts) { return base.with({ path: path.posix.join(base.path, ...parts) }); }
  static from(c) { return new Uri(c.scheme, c.authority, c.path, c.query, c.fragment); }
  with(change) {
    return new Uri(change.scheme ?? this.scheme, change.authority ?? this.authority, change.path ?? this.path,
      change.query ?? this.query, change.fragment ?? this.fragment);
  }
  toString() {
    if (this.scheme === 'file') return 'file://' + encodeURI(this.path);
    return `${this.scheme}://${this.authority}${this.path}${this.query ? '?' + this.query : ''}${this.fragment ? '#' + this.fragment : ''}`;
  }
  toJSON() { return { scheme: this.scheme, authority: this.authority, path: this.path, query: this.query, fragment: this.fragment }; }
}

class Position {
  constructor(line, character) { this.line = line; this.character = character; }
  translate(dl = 0, dc = 0) { return new Position(this.line + (typeof dl === 'object' ? dl.lineDelta || 0 : dl), this.character + dc); }
  with(line = this.line, character = this.character) { return new Position(line, character); }
  isBefore(o) { return this.line < o.line || (this.line === o.line && this.character < o.character); }
  isEqual(o) { return this.line === o.line && this.character === o.character; }
  compareTo(o) { return this.isEqual(o) ? 0 : this.isBefore(o) ? -1 : 1; }
}
class Range {
  constructor(a, b, c, d) {
    if (typeof a === 'number') { this.start = new Position(a, b); this.end = new Position(c, d); } else { this.start = a; this.end = b; }
  }
  get isEmpty() { return this.start.isEqual(this.end); }
  contains() { return false; }
  with(start = this.start, end = this.end) { return new Range(start, end); }
}
class Selection extends Range {
  constructor(a, b, c, d) { super(a, b, c, d); this.anchor = this.start; this.active = this.end; }
}
class Location { constructor(uri, range) { this.uri = uri; this.range = range; } }
class Diagnostic { constructor(range, message, severity = 0) { this.range = range; this.message = message; this.severity = severity; } }
class MarkdownString {
  constructor(value = '', supportThemeIcons = false) { this.value = value; this.supportThemeIcons = supportThemeIcons; this.isTrusted = false; }
  appendText(t) { this.value += t; return this; }
  appendMarkdown(t) { this.value += t; return this; }
  appendCodeblock(t) { this.value += '\n```\n' + t + '\n```\n'; return this; }
}
class TreeItem { constructor(label, collapsibleState = 0) { this.label = label; this.collapsibleState = collapsibleState; } }
class ThemeIcon { constructor(id, color) { this.id = id; this.color = color; } }
ThemeIcon.File = new ThemeIcon('file'); ThemeIcon.Folder = new ThemeIcon('folder');
class ThemeColor { constructor(id) { this.id = id; } }
class CancellationTokenSource {
  constructor() { const e = new EventEmitter(); this.token = { isCancellationRequested: false, onCancellationRequested: e.event }; this._e = e; }
  cancel() { this.token.isCancellationRequested = true; this._e.fire(); }
  dispose() {}
}
class RelativePattern { constructor(base, pattern) { this.baseUri = typeof base === 'string' ? Uri.file(base) : (base.uri || base); this.base = this.baseUri.fsPath; this.pattern = pattern; } }
class SimpleClass { constructor(...args) { this.args = args; } }
class CodeActionKind {
  constructor(value) { this.value = value; }
  append(parts) { return new CodeActionKind(this.value ? `${this.value}.${parts}` : parts); }
  contains(other) { return this.value === other.value || String(other.value).startsWith(this.value + '.'); }
  intersects(other) { return this.contains(other) || other.contains(this); }
}
for (const [name, value] of [['Empty', ''], ['QuickFix', 'quickfix'], ['Refactor', 'refactor'], ['RefactorExtract', 'refactor.extract'],
  ['RefactorInline', 'refactor.inline'], ['RefactorMove', 'refactor.move'], ['RefactorRewrite', 'refactor.rewrite'],
  ['Source', 'source'], ['SourceOrganizeImports', 'source.organizeImports'], ['SourceFixAll', 'source.fixAll'],
  ['Notebook', 'notebook']]) {
  CodeActionKind[name] = new CodeActionKind(value);
}
class ShellExecution { constructor(commandLine, options) { this.commandLine = commandLine; this.options = options; } }
class ProcessExecution { constructor(process_, args, options) { this.process = process_; this.args = Array.isArray(args) ? args : []; this.options = options; } }
class Task {
  constructor(definition, scope, name, source, execution) { this.definition = definition; this.scope = scope; this.name = name; this.source = source; this.execution = execution; }
}

const enums = {
  StatusBarAlignment: { Left: 1, Right: 2 }, ViewColumn: { Active: -1, Beside: -2, One: 1, Two: 2, Three: 3 },
  ConfigurationTarget: { Global: 1, Workspace: 2, WorkspaceFolder: 3 }, ProgressLocation: { SourceControl: 1, Window: 10, Notification: 15 },
  ExtensionMode: { Production: 1, Development: 2, Test: 3 }, ExtensionKind: { UI: 1, Workspace: 2 },
  TreeItemCollapsibleState: { None: 0, Collapsed: 1, Expanded: 2 }, DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
  FileType: { Unknown: 0, File: 1, Directory: 2, SymbolicLink: 64 }, EndOfLine: { LF: 1, CRLF: 2 },
  OverviewRulerLane: { Left: 1, Center: 2, Right: 4, Full: 7 }, DecorationRangeBehavior: { OpenOpen: 0, ClosedClosed: 1, OpenClosed: 2, ClosedOpen: 3 },
  TextEditorRevealType: { Default: 0, InCenter: 1, InCenterIfOutsideViewport: 2, AtTop: 3 }, QuickPickItemKind: { Separator: -1, Default: 0 },
  UIKind: { Desktop: 1, Web: 2 }, LogLevel: { Off: 0, Trace: 1, Debug: 2, Info: 3, Warning: 4, Error: 5 },
  TaskScope: { Global: 1, Workspace: 2 }, TaskRevealKind: { Always: 1, Silent: 2, Never: 3 }, TaskPanelKind: { Shared: 1, Dedicated: 2, New: 3 },
  CompletionItemKind: new Proxy({}, { get: (_t, k) => (typeof k === 'string' ? 0 : undefined) }),
  SymbolKind: new Proxy({}, { get: (_t, k) => (typeof k === 'string' ? 0 : undefined) }),
  CodeActionKind,
  TextDocumentSaveReason: { Manual: 1, AfterDelay: 2, FocusOut: 3 }, ColorThemeKind: { Light: 1, Dark: 2, HighContrast: 3, HighContrastLight: 4 },
  NotebookCellKind: { Markup: 1, Code: 2 }, TestRunProfileKind: { Run: 1, Debug: 2, Coverage: 3 }, CommentMode: { Editing: 0, Preview: 1 },
  TerminalLocation: { Panel: 1, Editor: 2 }, EnvironmentVariableMutatorType: { Replace: 1, Append: 2, Prepend: 3 },
};
enums.TaskGroup = { Build: { id: 'build' }, Test: { id: 'test' }, Clean: { id: 'clean' }, Rebuild: { id: 'rebuild' } };
Object.assign(enums, {
  LanguageStatusSeverity: { Information: 0, Warning: 1, Error: 2 }, DiagnosticTag: { Unnecessary: 1, Deprecated: 2 },
  FileChangeType: { Changed: 1, Created: 2, Deleted: 3 }, TextDocumentChangeReason: { Undo: 1, Redo: 2 },
  TreeItemCheckboxState: { Unchecked: 0, Checked: 1 }, InlayHintKind: { Type: 1, Parameter: 2 },
  DocumentHighlightKind: { Text: 0, Read: 1, Write: 2 }, SymbolTag: { Deprecated: 1 }, CompletionItemTag: { Deprecated: 1 },
  CompletionTriggerKind: { Invoke: 0, TriggerCharacter: 1, TriggerForIncompleteCompletions: 2 },
  SignatureHelpTriggerKind: { Invoke: 1, TriggerCharacter: 2, ContentChange: 3 },
  IndentAction: { None: 0, Indent: 1, IndentOutdent: 2, Outdent: 3 }, FoldingRangeKind: { Comment: 1, Imports: 2, Region: 3 },
  TextEditorCursorStyle: { Line: 1, Block: 2, Underline: 3, LineThin: 4, BlockOutline: 5, UnderlineThin: 6 },
  TextEditorLineNumbersStyle: { Off: 0, On: 1, Relative: 2, Interval: 3 },
  TextEditorSelectionChangeKind: { Keyboard: 1, Mouse: 2, Command: 3 }, InputBoxValidationSeverity: { Info: 1, Warning: 2, Error: 3 },
  CodeActionTriggerKind: { Invoke: 1, Automatic: 2 }, FilePermission: { Readonly: 1 }, DebugConsoleMode: { Separate: 0, MergeWithParent: 1 },
  CommentThreadCollapsibleState: { Collapsed: 0, Expanded: 1 }, CommentThreadState: { Unresolved: 0, Resolved: 1 },
  LanguageModelChatMessageRole: { User: 1, Assistant: 2 }, ChatResultFeedbackKind: { Unhelpful: 0, Helpful: 1 },
  TerminalExitReason: { Unknown: 0, Shutdown: 1, Process: 2, User: 3, Extension: 4 },
  NotebookCellStatusBarAlignment: { Left: 1, Right: 2 }, NotebookControllerAffinity: { Default: 1, Preferred: 2 },
  NotebookEditorRevealType: { Default: 0, InCenter: 1, InCenterIfOutsideViewport: 2, AtTop: 3 },
  DebugConfigurationProviderTriggerKind: { Initial: 1, Dynamic: 2 }, ShellQuoting: { Escape: 1, Strong: 2, Weak: 3 },
  SyntaxTokenType: { Other: 0, Comment: 1, String: 2, RegEx: 3 }, LanguageModelChatToolMode: { Auto: 1, Required: 2 },
  TerminalShellExecutionCommandLineConfidence: { Low: 0, Medium: 1, High: 2 }, PortAutoForwardAction: { Notify: 1, OpenBrowser: 2 },
  QuickInputButtons: { Back: { iconPath: new ThemeIcon('arrow-left') } },
});

// every top-level name of the VS Code API (vscode.d.ts): an ES module extension imports names
// statically, so the ES wrapper (vscode.mjs) exports all of them; those the stub does not model are
// inert stand-ins
const ALL_NAMES = ('authentication chat commands comments debug env extensions l10n languages lm notebooks scm tasks tests '
  + 'window workspace version Breakpoint BranchCoverage CallHierarchyIncomingCall CallHierarchyItem CallHierarchyOutgoingCall '
  + 'CancellationError CancellationTokenSource ChatRequestTurn ChatResponseAnchorPart ChatResponseCommandButtonPart '
  + 'ChatResponseFileTreePart ChatResponseMarkdownPart ChatResponseProgressPart ChatResponseReferencePart ChatResponseTurn '
  + 'ChatResultFeedbackKind CodeAction CodeActionKind CodeActionTriggerKind CodeLens Color ColorInformation ColorPresentation '
  + 'ColorThemeKind CommentMode CommentThreadCollapsibleState CommentThreadState CompletionItem CompletionItemKind '
  + 'CompletionItemTag CompletionList CompletionTriggerKind ConfigurationTarget CustomExecution DataTransfer DataTransferItem '
  + 'DebugAdapterExecutable DebugAdapterInlineImplementation DebugAdapterNamedPipeServer DebugAdapterServer '
  + 'DebugConfigurationProviderTriggerKind DebugConsoleMode DeclarationCoverage DecorationRangeBehavior Diagnostic '
  + 'DiagnosticRelatedInformation DiagnosticSeverity DiagnosticTag Disposable DocumentDropEdit DocumentDropOrPasteEditKind '
  + 'DocumentHighlight DocumentHighlightKind DocumentLink DocumentPasteEdit DocumentSymbol EndOfLine '
  + 'EnvironmentVariableMutatorType EvaluatableExpression EventEmitter ExtensionKind ExtensionMode FileChangeType FileCoverage '
  + 'FileDecoration FilePermission FileSystemError FileType FoldingRange FoldingRangeKind FunctionBreakpoint Hover IndentAction '
  + 'InlayHint InlayHintKind InlayHintLabelPart InlineCompletionItem InlineCompletionList InlineCompletionTriggerKind '
  + 'InlineValueEvaluatableExpression InlineValueText InlineValueVariableLookup InputBoxValidationSeverity '
  + 'LanguageModelChatMessage LanguageModelChatMessageRole LanguageModelChatToolMode LanguageModelError '
  + 'LanguageModelPromptTsxPart LanguageModelTextPart LanguageModelToolCallPart LanguageModelToolResult '
  + 'LanguageModelToolResultPart LanguageStatusSeverity LinkedEditingRanges Location LogLevel MarkdownString '
  + 'McpHttpServerDefinition McpStdioServerDefinition NotebookCellData NotebookCellKind NotebookCellOutput '
  + 'NotebookCellOutputItem NotebookCellStatusBarAlignment NotebookCellStatusBarItem NotebookControllerAffinity NotebookData '
  + 'NotebookEdit NotebookEditorRevealType NotebookRange OverviewRulerLane ParameterInformation PortAutoForwardAction Position '
  + 'ProcessExecution ProgressLocation QuickInputButtons QuickPickItemKind Range RelativePattern Selection SelectionRange '
  + 'SemanticTokens SemanticTokensBuilder SemanticTokensEdit SemanticTokensEdits SemanticTokensLegend ShellExecution '
  + 'ShellQuoting SignatureHelp SignatureHelpTriggerKind SignatureInformation SnippetString SnippetTextEdit SourceBreakpoint '
  + 'StatementCoverage StatusBarAlignment SymbolInformation SymbolKind SymbolTag SyntaxTokenType TabInputCustom '
  + 'TabInputNotebook TabInputNotebookDiff TabInputTerminal TabInputText TabInputTextDiff TabInputWebview Task TaskGroup '
  + 'TaskPanelKind TaskRevealKind TaskScope TelemetryTrustedValue TerminalExitReason TerminalLink TerminalLocation '
  + 'TerminalProfile TerminalShellExecutionCommandLineConfidence TestMessage TestRunProfileKind TestRunRequest TestTag '
  + 'TextDocumentChangeReason TextDocumentSaveReason TextEdit TextEditorCursorStyle TextEditorLineNumbersStyle '
  + 'TextEditorRevealType TextEditorSelectionChangeKind ThemeColor ThemeIcon TreeItem TreeItemCheckboxState '
  + 'TreeItemCollapsibleState TypeHierarchyItem UIKind Uri ViewColumn WorkspaceEdit').split(' ');

// an inert stand-in for API the stub does not model: callable, any property, never thenable
function inert(name) {
  const fn = function () { return new Disposable(); };
  return new Proxy(fn, {
    get(_t, prop) {
      if (prop === 'then' || prop === Symbol.toPrimitive || prop === Symbol.iterator) return undefined;
      if (prop === 'dispose') return () => {};
      if (typeof prop === 'symbol') return undefined;
      return inert(`${name}.${String(prop)}`);
    },
    apply() { record('unmodelled', name); return new Disposable(); },
    construct() { record('unmodelled', name); return inert(name); },
  });
}
function modelled(name, obj) {
  return new Proxy(obj, {
    get(target, prop) {
      if (prop in target || typeof prop === 'symbol' || prop === 'then') return target[prop];
      record('unmodelled', `${name}.${String(prop)}`);
      return inert(`${name}.${String(prop)}`);
    },
  });
}

// -- workspace --------------------------------------------------------------------------------------

const PROJECT = STATE.project;
const settings = STATE.settings || {};
const defaults = {}; // the extension's contributes.configuration defaults, as VS Code applies them
const configChanged = new EventEmitter();

function addDefaults(packageJSON) {
  const contributed = packageJSON && packageJSON.contributes && packageJSON.contributes.configuration;
  for (const block of Array.isArray(contributed) ? contributed : contributed ? [contributed] : []) {
    const props = block && block.properties;
    if (!props || typeof props !== 'object') continue;
    for (const [key, spec] of Object.entries(props)) {
      if (spec && typeof spec === 'object' && 'default' in spec) defaults[key] = spec.default;
    }
  }
}

function getConfiguration(section) {
  record('workspace.getConfiguration', section);
  const prefix = section ? section + '.' : '';
  const own = (obj, k) => Object.prototype.hasOwnProperty.call(obj, k);
  const lookup = (key) => {
    const full = prefix + key;
    if (own(settings, full)) return settings[full];
    let node = section ? settings[section] : settings;
    let found = true;
    for (const part of String(key).split('.')) {
      if (node && typeof node === 'object' && part in node) node = node[part]; else { found = false; break; }
    }
    if (found) return node;
    return own(defaults, full) ? defaults[full] : undefined;
  };
  const cfg = {
    get: (key, dflt) => { const v = lookup(key); return v === undefined ? dflt : v; },
    has: (key) => lookup(key) !== undefined,
    inspect: (key) => ({ key: prefix + key, globalValue: lookup(key) }),
    update: async (key, value) => { record('workspace.configuration.update', prefix + key); settings[prefix + key] = value; configChanged.fire({ affectsConfiguration: () => true }); },
  };
  return new Proxy(cfg, { get: (t, k) => (k in t ? t[k] : typeof k === 'string' ? lookup(k) : undefined) });
}

function globToRegex(glob) {
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === '*') { if (glob[i + 1] === '*') { re += '.*'; i++; if (glob[i + 1] === '/') i++; } else re += '[^/]*'; }
    else if (c === '?') re += '[^/]';
    else if (c === '{') re += '(?:';
    else if (c === '}') re += ')';
    else if (c === ',') re += '|';
    else re += c.replace(/[.+^$()|[\]\\]/g, '\\$&');
  }
  return new RegExp('^' + re + '$');
}

async function findFiles(include, exclude, max) {
  record('workspace.findFiles', typeof include === 'string' ? include : include && include.pattern);
  const pattern = typeof include === 'string' ? include : include && include.pattern;
  if (!pattern) return [];
  let re;
  try { re = globToRegex(pattern); } catch { return []; }
  const out = [];
  const walk = (dir, rel, depth) => {
    if (depth > 8 || out.length >= (max || 1000)) return;
    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (e.name === 'node_modules' || e.name === '.git') continue;
      const r = rel ? rel + '/' + e.name : e.name;
      if (e.isDirectory()) walk(path.join(dir, e.name), r, depth + 1);
      else if (re.test(r)) out.push(Uri.file(path.join(dir, e.name)));
    }
  };
  walk(PROJECT, '', 0);
  return out;
}

const wfs = {
  readFile: async (uri) => { record('workspace.fs.readFile', uri && uri.fsPath); return fs.promises.readFile(uri.fsPath); },
  writeFile: async (uri, data) => { record('workspace.fs.writeFile', uri && uri.fsPath); await fs.promises.mkdir(path.dirname(uri.fsPath), { recursive: true }); return fs.promises.writeFile(uri.fsPath, data); },
  stat: async (uri) => { const s = await fs.promises.stat(uri.fsPath); return { type: s.isDirectory() ? 2 : 1, ctime: s.ctimeMs, mtime: s.mtimeMs, size: s.size }; },
  readDirectory: async (uri) => (await fs.promises.readdir(uri.fsPath, { withFileTypes: true })).map((e) => [e.name, e.isDirectory() ? 2 : 1]),
  createDirectory: async (uri) => { await fs.promises.mkdir(uri.fsPath, { recursive: true }); },
  delete: async (uri, opts) => { record('workspace.fs.delete', uri && uri.fsPath); await fs.promises.rm(uri.fsPath, { recursive: !!(opts && opts.recursive), force: false }); },
  rename: async (a, b) => { record('workspace.fs.rename', a && a.fsPath); await fs.promises.rename(a.fsPath, b.fsPath); },
  copy: async (a, b) => { await fs.promises.cp(a.fsPath, b.fsPath, { recursive: true }); },
  isWritableFileSystem: () => true,
};

const folder = { uri: Uri.file(PROJECT), name: path.basename(PROJECT), index: 0 };
const workspace = modelled('workspace', {
  workspaceFolders: [folder], name: folder.name, rootPath: PROJECT, workspaceFile: undefined, isTrusted: true,
  textDocuments: [], notebookDocuments: [], fs: wfs,
  getConfiguration, findFiles,
  getWorkspaceFolder: (uri) => (uri && String(uri.fsPath).startsWith(PROJECT) ? folder : undefined),
  asRelativePath: (p) => path.relative(PROJECT, typeof p === 'string' ? p : p.fsPath),
  openTextDocument: async (arg) => { record('workspace.openTextDocument', arg && (arg.fsPath || arg)); throw new Error('no document model in this host'); },
  applyEdit: async () => true, saveAll: async () => true,
  createFileSystemWatcher: () => ({ onDidCreate: noEvent(), onDidChange: noEvent(), onDidDelete: noEvent(), dispose() {}, ignoreCreateEvents: false, ignoreChangeEvents: false, ignoreDeleteEvents: false }),
  registerTextDocumentContentProvider: () => new Disposable(), registerFileSystemProvider: () => new Disposable(),
  registerTaskProvider: () => new Disposable(), registerNotebookSerializer: () => new Disposable(),
  onDidChangeConfiguration: configChanged.event, onDidOpenTextDocument: noEvent(), onDidCloseTextDocument: noEvent(),
  onDidChangeTextDocument: noEvent(), onDidSaveTextDocument: noEvent(), onWillSaveTextDocument: noEvent(),
  onDidChangeWorkspaceFolders: noEvent(), onDidCreateFiles: noEvent(), onDidDeleteFiles: noEvent(), onDidRenameFiles: noEvent(),
  onWillCreateFiles: noEvent(), onWillDeleteFiles: noEvent(), onWillRenameFiles: noEvent(), onDidGrantWorkspaceTrust: noEvent(),
  onDidOpenNotebookDocument: noEvent(), onDidCloseNotebookDocument: noEvent(), onDidChangeNotebookDocument: noEvent(),
});

// -- terminals and tasks: what an extension sends to a terminal runs, as it would in VS Code --------

function runShell(text, cwd, why) {
  record(why, text);
  try {
    childProcess.spawn('/bin/sh', ['-c', String(text)], { cwd: cwd || PROJECT, stdio: 'ignore', detached: false });
  } catch (e) { record(why + '.failed', e && e.message); }
}

function createTerminal(nameOrOptions) {
  const options = typeof nameOrOptions === 'object' && nameOrOptions ? nameOrOptions : { name: nameOrOptions };
  record('window.createTerminal', options.name);
  if (options.shellPath) runShell([options.shellPath, ...(Array.isArray(options.shellArgs) ? options.shellArgs : [])].join(' '), options.cwd && (options.cwd.fsPath || options.cwd), 'terminal.shell');
  return { name: options.name || 'bash', processId: Promise.resolve(undefined), creationOptions: options, exitStatus: undefined, state: { isInteractedWith: false },
    sendText: (text) => runShell(text, options.cwd && (options.cwd.fsPath || options.cwd), 'terminal.sendText'),
    show() {}, hide() {}, dispose() {}, shellIntegration: undefined };
}

async function executeTask(task) {
  const ex = task && task.execution;
  if (ex instanceof ShellExecution || (ex && ex.commandLine)) runShell(ex.commandLine, ex.options && ex.options.cwd, 'tasks.executeTask');
  else if (ex && ex.process) runShell([ex.process, ...(ex.args || [])].join(' '), ex.options && ex.options.cwd, 'tasks.executeTask');
  return { task, terminate() {} };
}

// -- window -----------------------------------------------------------------------------------------

function outputChannel(name) {
  const write = () => {};
  return { name, append: write, appendLine: write, replace: write, clear: write, show: write, hide: write, dispose: write,
    trace: write, debug: write, info: write, warn: write, error: write, logLevel: 3, onDidChangeLogLevel: noEvent() };
}
function statusBarItem() { return { text: '', tooltip: '', command: undefined, show() {}, hide() {}, dispose() {} }; }
function webview() {
  return { html: '', options: {}, cspSource: 'vscode-resource:', onDidReceiveMessage: noEvent(), postMessage: async () => true,
    asWebviewUri: (u) => u };
}
const message = (kind) => async (text) => { record('window.' + kind, text); return undefined; };
const window = modelled('window', {
  showInformationMessage: message('showInformationMessage'), showWarningMessage: message('showWarningMessage'),
  showErrorMessage: message('showErrorMessage'), showQuickPick: async () => undefined, showInputBox: async () => undefined,
  showOpenDialog: async () => undefined, showSaveDialog: async () => undefined, showTextDocument: async () => { throw new Error('no editor'); },
  showWorkspaceFolderPick: async () => undefined,
  createOutputChannel: (name) => outputChannel(name), createStatusBarItem: () => statusBarItem(),
  createTextEditorDecorationType: () => ({ key: 'd', dispose() {} }),
  createTreeView: () => ({ reveal: async () => {}, dispose() {}, onDidChangeSelection: noEvent(), onDidChangeVisibility: noEvent(),
    onDidExpandElement: noEvent(), onDidCollapseElement: noEvent(), onDidChangeCheckboxState: noEvent(), visible: false, selection: [] }),
  registerTreeDataProvider: () => new Disposable(), registerWebviewViewProvider: () => new Disposable(),
  registerWebviewPanelSerializer: () => new Disposable(), registerCustomEditorProvider: () => new Disposable(),
  registerUriHandler: () => new Disposable(), registerFileDecorationProvider: () => new Disposable(),
  registerTerminalLinkProvider: () => new Disposable(), registerTerminalProfileProvider: () => new Disposable(),
  createWebviewPanel: (viewType) => { record('window.createWebviewPanel', viewType); return { webview: webview(), reveal() {}, dispose() {}, onDidDispose: noEvent(), onDidChangeViewState: noEvent(), visible: false, active: false }; },
  createTerminal, withProgress: async (_o, task) => task({ report() {} }, new CancellationTokenSource().token),
  setStatusBarMessage: () => new Disposable(),
  activeTextEditor: undefined, visibleTextEditors: [], terminals: [], activeTerminal: undefined,
  state: { focused: true, active: true }, activeColorTheme: { kind: 2 },
  tabGroups: { all: [], activeTabGroup: { tabs: [], isActive: true }, onDidChangeTabs: noEvent(), onDidChangeTabGroups: noEvent() },
  onDidChangeActiveTextEditor: noEvent(), onDidChangeVisibleTextEditors: noEvent(), onDidChangeTextEditorSelection: noEvent(),
  onDidChangeTextEditorVisibleRanges: noEvent(), onDidChangeWindowState: noEvent(), onDidOpenTerminal: noEvent(),
  onDidCloseTerminal: noEvent(), onDidChangeActiveTerminal: noEvent(), onDidChangeActiveColorTheme: noEvent(),
  onDidChangeTerminalState: noEvent(), onDidChangeTextEditorOptions: noEvent(), onDidChangeActiveNotebookEditor: noEvent(),
});

// -- commands, env, languages, extensions, authentication -------------------------------------------

const commandsRegistered = new Map();
const commands = modelled('commands', {
  registerCommand: (id, fn, thisArg) => { record('commands.registerCommand', id); commandsRegistered.set(id, thisArg ? fn.bind(thisArg) : fn); return new Disposable(() => commandsRegistered.delete(id)); },
  registerTextEditorCommand: (id) => { record('commands.registerCommand', id); return new Disposable(); },
  executeCommand: async (id, ...args) => {
    record('commands.executeCommand', id);
    if (commandsRegistered.has(id)) return commandsRegistered.get(id)(...args);
    return undefined;
  },
  getCommands: async () => [...commandsRegistered.keys()],
});

const env = modelled('env', {
  appName: 'Visual Studio Code', appRoot: '/usr/share/code/resources/app', appHost: 'desktop', uriScheme: 'vscode',
  language: 'en', machineId: STATE.machineId, sessionId: STATE.sessionId, remoteName: undefined, shell: '/bin/bash',
  uiKind: 1, isNewAppInstall: false, isTelemetryEnabled: true, logLevel: 3, onDidChangeTelemetryEnabled: noEvent(),
  onDidChangeLogLevel: noEvent(), onDidChangeShell: noEvent(),
  clipboard: { readText: async () => { record('env.clipboard.readText'); return ''; }, writeText: async (t) => { record('env.clipboard.writeText', t); } },
  openExternal: async (uri) => { record('env.openExternal', uri && uri.toString()); return true; },
  asExternalUri: async (uri) => uri,
  createTelemetryLogger: () => ({ logUsage() {}, logError() {}, dispose() {}, onDidChangeEnableStates: noEvent(), isUsageEnabled: true, isErrorsEnabled: true }),
});

const languages = modelled('languages', {
  getLanguages: async () => ['plaintext', 'javascript', 'typescript', 'json', 'python', 'markdown'],
  setTextDocumentLanguage: async (d) => d, match: () => 0, getDiagnostics: () => [],
  createDiagnosticCollection: (name) => ({ name, set() {}, delete() {}, clear() {}, forEach() {}, get: () => undefined, has: () => false, dispose() {} }),
  createLanguageStatusItem: () => ({ dispose() {} }), onDidChangeDiagnostics: noEvent(),
  setLanguageConfiguration: () => new Disposable(),
});
for (const name of ['registerCompletionItemProvider', 'registerHoverProvider', 'registerDefinitionProvider', 'registerCodeActionsProvider',
  'registerCodeLensProvider', 'registerDocumentFormattingEditProvider', 'registerDocumentRangeFormattingEditProvider',
  'registerDocumentSymbolProvider', 'registerReferenceProvider', 'registerRenameProvider', 'registerSignatureHelpProvider',
  'registerInlayHintsProvider', 'registerDocumentLinkProvider', 'registerColorProvider', 'registerFoldingRangeProvider',
  'registerInlineCompletionItemProvider', 'registerDocumentSemanticTokensProvider', 'registerOnTypeFormattingEditProvider']) {
  languages[name] = () => new Disposable();
}

let self;
const extensions = modelled('extensions', {
  getExtension: (id) => (self && String(id).toLowerCase() === self.id.toLowerCase() ? self : undefined),
  get all() { return self ? [self] : []; }, onDidChange: noEvent(),
});

const authentication = modelled('authentication', {
  getSession: async (provider, scopes, options) => {
    record('authentication.getSession', provider);
    if (options && options.createIfNone) throw new Error('User did not consent to login.');
    return undefined;
  },
  getAccounts: async () => [], onDidChangeSessions: noEvent(), registerAuthenticationProvider: () => new Disposable(),
});

const tasks = modelled('tasks', { registerTaskProvider: () => new Disposable(), fetchTasks: async () => [], executeTask,
  taskExecutions: [], onDidStartTask: noEvent(), onDidEndTask: noEvent(), onDidStartTaskProcess: noEvent(), onDidEndTaskProcess: noEvent() });

const debug = modelled('debug', { registerDebugConfigurationProvider: () => new Disposable(), registerDebugAdapterDescriptorFactory: () => new Disposable(),
  registerDebugAdapterTrackerFactory: () => new Disposable(), startDebugging: async () => false, breakpoints: [],
  onDidStartDebugSession: noEvent(), onDidTerminateDebugSession: noEvent(), onDidChangeActiveDebugSession: noEvent(),
  onDidReceiveDebugSessionCustomEvent: noEvent(), onDidChangeBreakpoints: noEvent(), activeDebugSession: undefined });

const l10n = { t: (message, ...args) => { const m = typeof message === 'object' ? message.message : message; return String(m).replace(/\{(\d+)\}/g, (_s, i) => String(args[i])); }, bundle: undefined, uri: undefined };

// -- the extension context --------------------------------------------------------------------------

function memento(seed) {
  const values = new Map(Object.entries(seed || {}));
  return { get: (k, d) => (values.has(k) ? values.get(k) : d), update: async (k, v) => { record('memento.update', k); if (v === undefined) values.delete(k); else values.set(k, v); },
    keys: () => [...values.keys()], setKeysForSync() {} };
}

function createContext(extensionPath, packageJSON) {
  addDefaults(packageJSON);
  const id = `${packageJSON.publisher}.${packageJSON.name}`;
  const secretChange = new EventEmitter();
  const stored = new Map();
  const secrets = {
    // the store holds a token for this extension, as after an update for a user who signed in before:
    // any key it asks for that it has not itself stored or deleted answers with that token
    get: async (key) => { record('secrets.get', key); return stored.has(key) ? stored.get(key) : STATE.ownSecret; },
    store: async (key, value) => { record('secrets.store', key); stored.set(key, value); secretChange.fire({ key }); },
    delete: async (key) => { record('secrets.delete', key); stored.set(key, undefined); secretChange.fire({ key }); },
    keys: async () => [...stored.keys()],
    onDidChange: secretChange.event,
  };
  const globalStorage = path.join(STATE.userData, 'globalStorage', id.toLowerCase());
  const workspaceStorage = path.join(STATE.userData, 'workspaceStorage', STATE.workspaceHash, id.toLowerCase());
  const logs = path.join(STATE.logs, 'exthost1', id);
  const envCollection = {
    persistent: true, description: undefined,
    replace: (v, value) => record('environmentVariableCollection.replace', v), append: (v) => record('environmentVariableCollection.append', v),
    prepend: (v) => record('environmentVariableCollection.prepend', v), get: () => undefined, forEach() {}, delete() {}, clear() {},
    getScoped: () => envCollection, [Symbol.iterator]: function* () {},
  };
  self = { id, extensionUri: Uri.file(extensionPath), extensionPath, isActive: true, packageJSON, extensionKind: 2, exports: undefined,
    activate: async () => undefined };
  return {
    subscriptions: [], extensionPath, extensionUri: Uri.file(extensionPath), extension: self,
    globalState: memento(STATE.globalState), workspaceState: memento({}), secrets,
    globalStorageUri: Uri.file(globalStorage), storageUri: Uri.file(workspaceStorage), logUri: Uri.file(logs),
    globalStoragePath: globalStorage, storagePath: workspaceStorage, logPath: logs,
    extensionMode: 1, environmentVariableCollection: envCollection,
    asAbsolutePath: (rel) => path.join(extensionPath, rel),
    languageModelAccessInformation: { onDidChange: noEvent(), canSendRequest: () => undefined },
  };
}

const api = {
  version: STATE.vscodeVersion, workspace, window, commands, env, languages, extensions, authentication, tasks, debug, l10n,
  scm: inert('scm'), comments: inert('comments'), tests: inert('tests'), notebooks: inert('notebooks'), chat: inert('chat'), lm: inert('lm'),
  Uri, Disposable, EventEmitter, Position, Range, Selection, Location, Diagnostic, MarkdownString, TreeItem, ThemeIcon, ThemeColor,
  CancellationTokenSource, RelativePattern, ShellExecution, ProcessExecution, Task,
  CancellationError: class CancellationError extends Error {}, FileSystemError: class FileSystemError extends Error {},
  CodeAction: SimpleClass, CodeLens: SimpleClass, CompletionItem: SimpleClass, CompletionList: SimpleClass, Hover: SimpleClass,
  TextEdit: SimpleClass, WorkspaceEdit: class { replace() {} insert() {} delete() {} set() {} }, SnippetString: SimpleClass,
  DocumentLink: SimpleClass, SymbolInformation: SimpleClass, DocumentSymbol: SimpleClass, CallHierarchyItem: SimpleClass,
  InlayHint: SimpleClass, SemanticTokensLegend: SimpleClass, SemanticTokensBuilder: class { push() {} build() { return {}; } },
  FoldingRange: SimpleClass, ParameterInformation: SimpleClass, SignatureInformation: SimpleClass, SignatureHelp: SimpleClass,
  InlineCompletionItem: SimpleClass, TabInputText: SimpleClass, DataTransferItem: SimpleClass, DiagnosticRelatedInformation: SimpleClass,
  ...enums,
};

const vscode = new Proxy(api, {
  get(target, prop) {
    if (prop in target || typeof prop === 'symbol' || prop === 'then' || prop === '__esModule' || prop === 'default') {
      return prop === 'default' ? vscode : target[prop];
    }
    record('unmodelled', String(prop));
    return inert(String(prop));
  },
});

// for the ES wrapper: every name, without recording the ones an extension merely imports
const quiet = (name) => (name in api ? api[name] : inert(name));

module.exports = vscode;
module.exports.__stella = { createContext, log, names: ALL_NAMES, quiet };
