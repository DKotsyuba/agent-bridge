/** Synthetic lifecycle contract check; no native sessions, sockets or models. */
import { test, mock } from 'node:test';
import assert from 'node:assert/strict';
import childProcess from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import { EventEmitter } from 'node:events';
import { Writable } from 'node:stream';

test('native facts preserve prompt data, correlate children and invalidate a lost feed', { timeout: 5000 }, async () => {
  /** @type {Array<Record<string,string>>} Metadata sent to the existing hook client. */
  const calls = [];
  /** @type {Array<()=>void>} Checkpoints resolved by actual hook writes. */
  const checkpoints = [];
  mock.method(childProcess, 'execFile', (command, args, options, callback) => {
    assert.equal(command, '/owned/hook');
    assert.deepEqual(args, ['/owned/channel', 'opencode']);
    assert.equal(options.timeout, 5000);
    return { stdin: new Writable({ write(bytes, encoding, done) {
      calls.push(JSON.parse(bytes.toString()));
      for (const checkpoint of checkpoints.splice(0)) checkpoint();
      done(); callback(null, '', '');
    } }) };
  });
  syncBuiltinESMExports();
  const { default: plugin } = await import('./index.js');
  /** @type {Map<string,(event:object)=>Promise<void>>} Native registered callbacks. */
  const hooks = new Map();
  /** @type {(value:{done:boolean,value?:object})=>void} Active native event consumer. */
  let next;
  /** @type {number} Disposed hook registrations. */
  let disposed = 0;
  const context = {
    app: { version: '2.0.28' }, options: { channel: '/owned/channel', hookCommand: '/owned/hook' },
    session: { get: async ({ sessionID }) => ({ id: sessionID, ...(sessionID === 'child' ? { parentID: 'root' } : {}) }),
      hook: async (name, callback) => { hooks.set(name, callback); return { dispose: async () => { disposed++; } }; } },
    tool: { hook: async (name, callback) => { hooks.set(name, callback); return { dispose: async () => { disposed++; } }; } },
    event: { subscribe: async () => ({ [Symbol.asyncIterator]: () => ({
      next: () => new Promise(resolve => { next = resolve; }),
      return: async () => { next({ done: true }); return { done: true }; },
    }) }) },
  };
  /** Wait for actual completed hook writes; no timing-based readiness claim.
   * @param {number} count Required emitted metadata records. @returns {Promise<void>} Checkpoint. */
  async function until(count) {
    while (calls.length < count) await new Promise(resolve => checkpoints.push(resolve));
  }
  try {
    const dispose = await plugin.setup(context);
    const prompt = Object.freeze({ sessionID: 'root', messageID: 'message', prompt: Object.freeze({ text: 'PRIVATE_PROMPT' }) });
    await hooks.get('prompt')(prompt);
    assert.deepEqual(calls.map(value => value.hook_event_name), ['SessionStart', 'OpenCodeActivity']);
    next({ done: false, value: { type: 'session.execution.succeeded', data: { sessionID: 'root' } } });
    await until(3);
    assert.equal(calls[2].hook_event_name, 'Stop');
    await hooks.get('execute.before')({ sessionID: 'child', id: 'native-call', tool: 'finish', input: { secret: 'PRIVATE_ARGUMENT' } });
    assert.deepEqual(calls.slice(3).map(value => [value.hook_event_name, value.agent_id]), [['SessionStart', 'child'], ['PreToolUse', 'child']]);
    assert.equal(calls[4].tool_use_id, 'native-call');
    next({ done: true });
    await until(7);
    assert.deepEqual(calls.slice(5).map(value => value.hook_event_name), ['OpenCodeUnknown', 'OpenCodeUnknown']);
    await hooks.get('prompt')({ sessionID: 'root' });
    assert.equal(calls.length, 7);
    await dispose();
    assert.equal(disposed, 2);
    assert.equal(calls.length, 7, 'feed loss and later disposal share one final invalidation');
    assert.equal(JSON.stringify(calls).includes('PRIVATE_'), false);
    await assert.rejects(plugin.setup({ ...context, app: { version: 'other' } }));
  } finally {
    mock.restoreAll();
    syncBuiltinESMExports();
  }
});

for (const failedStage of ['prompt', 'return', 'both']) test(`cleanup awaits feed, return and drain after ${failedStage} rejection`, { timeout: 5000 }, async () => {
  /** @type {Array<Record<string,string>>} Metadata sent to the existing hook client. */
  const calls = [];
  /** @type {Array<()=>void>} Checkpoints resolved by actual hook writes. */
  const checkpoints = [];
  /** @type {(()=>void)|undefined} Completion of the withheld in-flight `PreToolUse` hook. */
  let release;
  /** @type {()=>void} Completion of the independently withheld iterator return. */
  let returnRelease;
  /** @type {Promise<void>} Controlled native iterator-return completion. */
  const returning = new Promise(resolve => { returnRelease = resolve; });
  /** @type {()=>void} Completion of the independently withheld feed read. */
  let feedRelease;
  mock.method(childProcess, 'execFile', (command, args, options, callback) => ({ stdin: new Writable({ write(bytes, encoding, done) {
    const payload = JSON.parse(bytes.toString());
    calls.push(payload);
    for (const checkpoint of checkpoints.splice(0)) checkpoint();
    done();
    if (payload.hook_event_name === 'PreToolUse') release = () => callback(null, '', ''); else callback(null, '', '');
  } }) }));
  syncBuiltinESMExports();
  const { default: plugin } = await import('./index.js');
  /** @type {Map<string,(event:object)=>Promise<void>>} Native registered callbacks. */
  const hooks = new Map();
  /** @type {{prompt:number,tool:number,returned:number}} Disposal stage counters. */
  const stages = { prompt: 0, tool: 0, returned: 0 };
  const failure = new Error('prompt dispose failed');
  const returnFailure = new Error('iterator return failed');
  const context = {
    app: { version: '2.0.28' }, options: { channel: '/owned/channel', hookCommand: '/owned/hook' },
    session: { get: async ({ sessionID }) => ({ id: sessionID }),
      hook: async (name, callback) => { hooks.set(name, callback); return { dispose: async () => { stages.prompt++; if (failedStage !== 'return') throw failure; } }; } },
    tool: { hook: async (name, callback) => { hooks.set(name, callback); return { dispose: async () => { stages.tool++; } }; } },
    event: { subscribe: async () => ({ [Symbol.asyncIterator]: () => ({
      next: () => new Promise(resolve => { feedRelease = () => resolve({ done: true }); }),
      return: async () => { stages.returned++; await returning; if (failedStage !== 'prompt') throw returnFailure; return { done: true }; },
    }) }) },
  };
  try {
    const dispose = await plugin.setup(context);
    await hooks.get('prompt')({ sessionID: 'root' });
    assert.deepEqual(calls.map(value => value.hook_event_name), ['SessionStart', 'OpenCodeActivity']);
    const inFlight = hooks.get('execute.before')({ sessionID: 'root', id: 'native-call', tool: 'finish' });
    while (calls.length < 3) await new Promise(resolve => checkpoints.push(resolve));
    let settled = false;
    const completion = dispose();
    const disposal = completion.finally(() => { settled = true; });
    assert.equal(dispose(), completion, 'repeated disposal shares completion');
    const rejected = assert.rejects(disposal, failedStage === 'return' ? returnFailure : failure);
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(settled, false, 'disposal waits for in-flight serialized work');
    release();
    await inFlight;
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(settled, false, 'disposal awaits native iterator return');
    feedRelease();
    returnRelease();
    await rejected;
    assert.deepEqual(stages, { prompt: 1, tool: 1, returned: 1 });
    assert.deepEqual(calls.slice(2).map(value => value.hook_event_name), ['PreToolUse', 'OpenCodeUnknown']);
    assert.equal(calls.length, 4, 'one invalidation per retained session');
    await hooks.get('prompt')({ sessionID: 'root' });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(calls.length, 4, 'no background cleanup or observations after disposal');
  } finally {
    mock.restoreAll();
    syncBuiltinESMExports();
  }
});

test('feed cancellation retains no handler per completed native event', { timeout: 10000 }, async () => {
  assert.equal(typeof global.gc, 'function', 'run with --expose-gc');
  mock.method(childProcess, 'execFile', (command, args, options, callback) => ({ stdin: new Writable({ write(bytes, encoding, done) { done(); callback(null, '', ''); } }) }));
  syncBuiltinESMExports();
  const { default: plugin } = await import('./index.js');
  const total = 100_001;
  let reads = 0;
  /** @type {()=>void} Signals that every synthetic completed read was consumed. */
  let reached;
  const consumed = new Promise(resolve => { reached = resolve; });
  /** @type {((value:{done:boolean})=>void)|undefined} Completes the final pending native read. */
  let pending;
  const iterator = {
    next: () => {
      reads++;
      if (reads <= total) {
        if (reads === total) reached();
        return Promise.resolve({ done: false, value: { type: 'ignored', data: {} } });
      }
      return new Promise(resolve => { pending = resolve; });
    },
    return: async () => { pending?.({ done: true }); return { done: true }; },
  };
  const disposable = { dispose: async () => {} };
  const context = {
    app: { version: '2.0.28' }, options: { channel: '/owned/channel', hookCommand: '/owned/hook' },
    session: { hook: async () => disposable }, tool: { hook: async () => disposable },
    event: { subscribe: async () => ({ [Symbol.asyncIterator]: () => iterator }) },
  };
  try {
    global.gc();
    const before = process.memoryUsage().heapUsed;
    const dispose = await plugin.setup(context);
    await consumed;
    await new Promise(resolve => setImmediate(resolve));
    global.gc();
    const retained = process.memoryUsage().heapUsed - before;
    assert.ok(retained < 8 * 1024 * 1024, `completed reads retained ${retained} bytes`);
    await dispose();
    global.gc();
    assert.ok(process.memoryUsage().heapUsed - before < 8 * 1024 * 1024, 'cleanup releases the pending read');
  } finally {
    mock.restoreAll();
    syncBuiltinESMExports();
  }
});

test('separated overflow episodes each invalidate, with a Stop between them', { timeout: 10000 }, async () => {
  /** @type {Array<Record<string,string>>} Metadata sent to the existing hook client. */
  const calls = [];
  /** @type {Array<()=>void>} Hook completions withheld while the native consumer is slow. */
  const held = [];
  /** @type {boolean} Whether new hook writes are withheld instead of completed. */
  let slow = true;
  mock.method(childProcess, 'execFile', (command, args, options, callback) => ({ stdin: new Writable({
    /** Record one hook payload and complete the fake hook process, immediately or on release.
     * @param {Buffer} bytes UTF-8 JSON metadata written to the hook's stdin.
     * @param {string} encoding Stream encoding, unused for buffers.
     * @param {(error?:Error|null)=>void} done Acknowledges the stdin write, always without error.
     * @returns {void} Appends the parsed payload to `calls`; while `slow`, the exec callback is
     *   withheld in `held` until the test releases it, otherwise it fires at once. */
    write(bytes, encoding, done) {
      calls.push(JSON.parse(bytes.toString()));
      done();
      if (slow) held.push(() => callback(null, '', '')); else callback(null, '', '');
    },
  }) }));
  syncBuiltinESMExports();
  const { default: plugin } = await import('./index.js');
  /** @type {Map<string,(event:object)=>Promise<void>>} Native registered callbacks. */
  const hooks = new Map();
  /** @type {(value:{done:boolean,value?:object})=>void} Active native event consumer. */
  let next;
  const context = {
    app: { version: '2.0.28' }, options: { channel: '/owned/channel', hookCommand: '/owned/hook' },
    session: { get: async ({ sessionID }) => ({ id: sessionID }),
      hook: async (name, callback) => { hooks.set(name, callback); return { dispose: async () => {} }; } },
    tool: { hook: async (name, callback) => { hooks.set(name, callback); return { dispose: async () => {} }; } },
    event: { subscribe: async () => ({ [Symbol.asyncIterator]: () => ({
      next: () => new Promise(resolve => { next = resolve; }),
      return: async () => { next({ done: true }); return { done: true }; },
    }) }) },
  };
  /** Release every withheld hook until all accepted work and the queued invalidation settled.
   * @returns {Promise<void>} Quiescence after a bounded number of event-loop turns. */
  async function drain() {
    slow = false;
    for (let turn = 0; turn < 50; turn++) {
      for (const release of held.splice(0)) release();
      await new Promise(resolve => setImmediate(resolve));
    }
  }
  /** Overload the bounded queue while its first hook is withheld.
   * @returns {Promise<void>} Settled after the burst and a full drain. */
  async function burst() {
    slow = true;
    for (let index = 0; index < 70; index++) hooks.get('prompt')({ sessionID: 'root' });
    await drain();
  }
  /** @returns {string[]} Hook event names recorded so far. */
  const names = () => calls.map(value => value.hook_event_name);
  try {
    const dispose = await plugin.setup(context);
    await burst();
    assert.equal(names().filter(name => name === 'OpenCodeActivity').length, 64, 'excess activity is dropped, not buffered');
    assert.equal(names().at(-1), 'OpenCodeUnknown', 'first episode invalidates after accepted work');
    next({ done: false, value: { type: 'session.execution.succeeded', data: { sessionID: 'root' } } });
    await drain();
    assert.equal(names().at(-1), 'Stop', 'a Stop between episodes is still delivered');
    await burst();
    assert.equal(names().filter(name => name === 'OpenCodeActivity').length, 128);
    assert.equal(names().at(-1), 'OpenCodeUnknown', 'second separated episode invalidates the stale Stop');
    assert.equal(names().filter(name => name === 'OpenCodeUnknown').length, 2);
    await dispose();
  } finally {
    mock.restoreAll();
    syncBuiltinESMExports();
  }
});

test('no observation is accepted behind a queued overload invalidation', { timeout: 10000 }, async () => {
  /** @type {Array<Record<string,string>>} Metadata sent to the existing hook client. */
  const calls = [];
  /** @type {Array<()=>void>} Hook completions released one at a time by the test. */
  const held = [];
  /** @type {boolean} Whether new hook writes are withheld instead of completed. */
  let slow = true;
  mock.method(childProcess, 'execFile', (command, args, options, callback) => ({ stdin: new Writable({
    /** Record one hook payload and complete the fake hook process, immediately or on release.
     * @param {Buffer} bytes UTF-8 JSON metadata written to the hook's stdin.
     * @param {string} encoding Stream encoding, unused for buffers.
     * @param {(error?:Error|null)=>void} done Acknowledges the stdin write, always without error.
     * @returns {void} Appends the parsed payload to `calls`; while `slow`, the exec callback is
     *   withheld in `held` until the test releases it, otherwise it fires at once. */
    write(bytes, encoding, done) {
      calls.push(JSON.parse(bytes.toString()));
      done();
      if (slow) held.push(() => callback(null, '', '')); else callback(null, '', '');
    },
  }) }));
  syncBuiltinESMExports();
  const { default: plugin } = await import('./index.js');
  /** @type {Map<string,(event:object)=>Promise<void>>} Native registered callbacks. */
  const hooks = new Map();
  /** @type {(value:{done:boolean,value?:object})=>void} Active native event consumer. */
  let next;
  const context = {
    app: { version: '2.0.28' }, options: { channel: '/owned/channel', hookCommand: '/owned/hook' },
    session: { get: async ({ sessionID }) => ({ id: sessionID }),
      hook: async (name, callback) => { hooks.set(name, callback); return { dispose: async () => {} }; } },
    tool: { hook: async (name, callback) => { hooks.set(name, callback); return { dispose: async () => {} }; } },
    event: { subscribe: async () => ({ [Symbol.asyncIterator]: () => ({
      next: () => new Promise(resolve => { next = resolve; }),
      return: async () => { next({ done: true }); return { done: true }; },
    }) }) },
  };
  /** @returns {Promise<void>} One event-loop turn, letting released hooks settle. */
  const turn = () => new Promise(resolve => setImmediate(resolve));
  try {
    const dispose = await plugin.setup(context);
    for (let index = 0; index < 70; index++) hooks.get('prompt')({ sessionID: 'root' });
    await turn();
    // Complete two withheld hooks so one accepted slot frees while the invalidation is still queued.
    for (let index = 0; index < 2; index++) { held.shift()(); await turn(); }
    next({ done: false, value: { type: 'session.execution.succeeded', data: { sessionID: 'root' } } });
    hooks.get('prompt')({ sessionID: 'root' });
    slow = false;
    for (let index = 0; index < 50; index++) { for (const release of held.splice(0)) release(); await turn(); }
    const names = calls.map(value => value.hook_event_name);
    assert.equal(names.at(-1), 'OpenCodeUnknown', 'the invalidation is the last word after the overload');
    assert.equal(names.includes('Stop'), false, 'a restoring Stop is not queued behind the invalidation');
    await dispose();
  } finally {
    mock.restoreAll();
    syncBuiltinESMExports();
  }
});

// Protected context comes from the native callback, not identically named input fields.
for (const version of ['2.0.28', '2.2.5', '2.3.0', '2.6.6']) test(`OpenCode ${version}: native MCP preserves permissions, serializes calls and never replaces a committed result`, { timeout: 5000 }, async () => {
  const net = await import('node:net');
  const { EventEmitter } = await import('node:events');
  const controls = [], executed = [], observations = [], hooks = new Map();
  mock.method(net.default, 'createConnection', path => {
    const socket = new EventEmitter();
    socket.setTimeout = () => socket;
    socket.destroy = () => socket;
    socket.write = bytes => {
      const request = JSON.parse(bytes); controls.push(request);
      assert.ok(path.includes('mcp-' + process.pid + '-'));
      queueMicrotask(() => socket.emit('data', Buffer.from(JSON.stringify({ ok: !(request.op === 'end' && request.call_id === 'call-cleanup-fail') }) + '\n')));
    };
    queueMicrotask(() => socket.emit('connect'));
    return socket;
  });
  mock.method(childProcess, 'execFile', (command, args, options, callback) => ({ stdin: new Writable({ write(bytes, encoding, done) { observations.push(JSON.parse(bytes.toString())); done(); callback(null, '', ''); } }) }));
  syncBuiltinESMExports();
  let releaseFirst, firstStarted;
  const gate = new Promise(resolve => { releaseFirst = resolve; });
  const ready = new Promise(resolve => { firstStarted = resolve; });
  const result = { output: 'unchanged result', content: [{ type: 'text', text: 'COMMITTED' }] };
  const denied = new Error('original native permission refusal');
  const tool = { id: 'pool_probe', name: 'probe', options: { namespace: 'pool' }, execute: async (input, context) => {
    executed.push(context.id);
    if (context.id === 'call-1') { firstStarted(); await gate; }
    if (input.denied) throw denied;
    return result;
  } };
  let finishFeed;
  const ctx = { app: { version }, options: { channel: '/owned/channel', hookCommand: '/owned/hook', contextDirectory: '/owned/context', mcpServers: ['pool'] },
    session: { get: async ({ sessionID }) => ({ id: sessionID }), hook: async () => ({ dispose: async () => {} }) },
    tool: { transform: async callback => { callback({ list: () => [tool], update: (id, mutate) => { assert.equal(id, tool.id); mutate(tool); } }); return { dispose: async () => {} }; }, hook: async (name, callback) => { hooks.set(name, callback); return { dispose: async () => {} }; } },
    event: { subscribe: async () => ({ [Symbol.asyncIterator]: () => ({ next: () => new Promise(resolve => { finishFeed = resolve; }), return: async () => { finishFeed({ done: true }); return { done: true }; } }) }) },
  };
  let dispose;
  try {
    const { default: plugin } = await import('./index.js'); dispose = await plugin.setup(ctx);
    await hooks.get('execute.before')({ sessionID: 'ses-real', id: 'call-1', tool: tool.id });
    assert.equal(observations.at(-1).tool_name, 'mcp__pool__probe');
    assert.equal(observations.at(-1).tool_use_id, 'call-1');
    await hooks.get('execute.before')({ sessionID: 'ses-real', id: 'call-shell', tool: 'shell' });
    assert.equal(observations.at(-1).tool_name, 'shell');
    const first = tool.execute({ session_id: 'model-spoof', call_id: 'model-spoof' }, { sessionID: 'ses-real', id: 'call-1' });
    const second = tool.execute({ value: 2 }, { sessionID: 'ses-real', id: 'call-2' });
    await ready;
    assert.deepEqual(executed, ['call-1']);
    assert.equal(controls[0].context.call_id, 'call-1'); assert.equal(controls[0].context.session_id, 'ses-real');
    assert.equal(controls[0].context.arguments.call_id, 'model-spoof');
    releaseFirst(); const answers = await Promise.all([first, second]); assert.ok(answers.every(answer => answer === result));
    assert.deepEqual(controls.slice(0,4).map(value => [value.op, value.context?.call_id ?? value.call_id]), [['begin','call-1'],['end','call-1'],['begin','call-2'],['end','call-2']]);
    await assert.rejects(tool.execute({ denied: true }, { sessionID: 'ses-real', id: 'call-denied' }), error => error === denied);
    assert.equal(await tool.execute({}, { sessionID: 'ses-real', id: 'call-cleanup-fail' }), result);
    await assert.rejects(tool.execute({}, { sessionID: 'ses-real', id: 'call-after-failed-cleanup' }), /unavailable/);
    assert.ok(!executed.includes('call-after-failed-cleanup'));
  } finally { await dispose?.(); mock.restoreAll(); syncBuiltinESMExports(); }
});

/** Start the plugin with context delivery against a real hook process that logs its
 * arguments and every stdin line, and answers context points from `script`.
 * @param {string} version OpenCode version. @param {string} script Shell run after the first stdin line, with it in `$line`.
 * @param {object|null} [inject] Plugin option; null leaves it out.
 * @returns {Promise<{hooks:Map<string,Function>,log:()=>Promise<string[]>,publish:(event:object)=>void,dispose:()=>Promise<void>}>} Native callbacks and the hook's log. */
async function contextHost(version, script, inject = { timeoutMs: 1600, pullGeneration: 9 }) {
  const { mkdtemp, readFile, rm, writeFile } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const dir = await mkdtemp(join(tmpdir(), 'oc-'));
  const hookCommand = join(dir, 'hook');
  await writeFile(hookCommand, `#!/bin/sh
IFS= read -r line; echo "$*|$line" >> '${dir}/log'
case "$line" in *PostToolUse*|*UserPromptSubmit*) ;; *) exit 0;; esac
${script}
if IFS= read -r answer; then echo "answer|$answer" >> '${dir}/log'; else echo 'answer|closed' >> '${dir}/log'; fi
`, { mode: 0o700 });
  const hooks = new Map();
  let publish;
  const register = async (name, callback) => { hooks.set(name, callback); return { dispose: async () => {} }; };
  const { default: plugin } = await import('./index.js');
  const dispose = await plugin.setup({
    app: { version }, options: { channel: '/owned/channel', hookCommand, ...(inject ? { inject } : {}) },
    session: { hook: register, get: async ({ sessionID }) => ({ id: sessionID, ...(sessionID === 'child' ? { parentID: 'root' } : {}) }) },
    tool: { hook: register },
    event: { subscribe: async () => ({ [Symbol.asyncIterator]: () => ({
      next: () => new Promise(resolve => { publish = value => resolve(value ? { done: false, value } : { done: true }); }),
      return: async () => { publish(); return { done: true }; },
    }) }) },
  });
  return { hooks, publish: event => publish(event),
    log: async () => (await readFile(join(dir, 'log'), 'utf8')).trim().split('\n'),
    dispose: async () => { await dispose(); await rm(dir, { recursive: true }); } };
}

/** One shell line that prints Bridge context `text`. */
const reply = text => `printf '%s\\n' '${JSON.stringify({ hookSpecificOutput: { hookEventName: 'x', additionalContext: text } })}'`;

/** A completed native tool event with `result`. */
const completed = (id, result, extra = {}) => ({ sessionID: 'root', id, tool: 'edit', status: 'completed', result, ...extra });

for (const version of ['2.3.0', '2.6.6']) test(`OpenCode ${version}: context joins the tool result or prompt before it is confirmed`, { timeout: 20000 }, async () => {
  const host = await contextHost(version, reply('CONTEXT'));
  try {
    const before = event => host.hooks.get('execute.before')({ sessionID: 'root', tool: 'edit', ...event });
    const after = async event => { await host.hooks.get('execute.after')(event); return event.result; };
    await before({ id: 'a' });
    const native = Object.freeze({ content: Object.freeze([Object.freeze({ type: 'text', text: 'DONE' })]), output: Object.freeze({ files: 1 }) });
    assert.deepEqual(await after(completed('a', native)), { content: [{ type: 'text', text: 'DONE\n\nCONTEXT' }], output: { files: 1 } });
    const lines = await host.log();
    assert.equal(lines.at(-1), 'answer|applied');
    assert.equal(lines.at(-2), '/owned/channel opencode --pull-gen 9|' + JSON.stringify({ hook_event_name: 'PostToolUse', session_id: 'root', tool_use_id: 'a', tool_name: 'edit' }));
    assert.ok(lines.slice(0, -2).every(line => line.startsWith('/owned/channel opencode|')), 'plain observations offer no pull');
    // Without content the model reads `output`, which must survive.
    assert.deepEqual(await after(completed('b', { output: 'RAW', content: [] })), { content: [{ type: 'text', text: 'RAW\n\nCONTEXT' }], output: 'RAW\n\nCONTEXT' });
    assert.deepEqual((await after(completed('c', { output: { n: 1 } }))).content, [{ type: 'text', text: '{"n":1}\n\nCONTEXT' }]);
    assert.deepEqual((await after(completed('d', { content: 'TEXT' }))).content, [{ type: 'text', text: 'TEXT\n\nCONTEXT' }]);
    assert.deepEqual((await after(completed('e', { content: [{ type: 'file', uri: 'data:,x' }] }))).content, [{ type: 'file', uri: 'data:,x' }, { type: 'text', text: 'CONTEXT' }]);

    const prompt = { text: 'user text', files: [{ uri: 'data:,own' }] };
    await host.hooks.get('prompt')({ sessionID: 'child', prompt });
    assert.equal(prompt.text, 'user text');
    assert.deepEqual(prompt.files, [{ uri: 'data:,own' }, { uri: 'data:text/plain;base64,Q09OVEVYVA==', name: 'agent-bridge-context.txt', description: 'Agent Bridge context' }]);
    assert.match((await host.log()).at(-2), /"hook_event_name":"UserPromptSubmit","session_id":"child","agent_id":"child"/);

    // Neither a failed call nor a code-mode nested call has a model-visible result.
    const count = (await host.log()).length;
    const failed = { ...completed('f'), status: 'error', error: new Error('x') };
    await after(failed);
    assert.equal(failed.result, undefined);
    await before({ id: 'code', tool: 'execute' });
    assert.deepEqual(await after(completed('code', { content: 'INNER' })), { content: 'INNER' });
    assert.deepEqual(await after(completed('marked', { content: 'INNER' }, { codemode: true })), { content: 'INNER' });
    assert.equal((await host.log()).length, count + 1, 'only the outer PreToolUse was observed');
    assert.deepEqual((await after(completed('code', { content: 'OUTER' }, { tool: 'execute' }))).content[0].text, 'OUTER\n\nCONTEXT');

    host.publish({ type: 'session.compaction.ended', data: { sessionID: 'root' } });
    await before({ id: 'later' });
    while (!(await host.log()).some(line => line.endsWith('"source":"compact"}'))) await new Promise(resolve => setTimeout(resolve, 10));
  } finally { await host.dispose(); }
});

for (const [name, script, answer] of [
  ['an unreadable reply', "echo 'not json'", 'answer|closed'],
  ['an empty context', reply(''), 'answer|closed'],
  ['a reply past the deadline', `exec 3>&1; sleep 3; ${reply('LATE')}`, undefined],
  ['no context', 'exit 0', undefined],
]) test(`${name} leaves the result unchanged and unconfirmed`, { timeout: 20000 }, async () => {
  const host = await contextHost('2.6.6', script);
  try {
    await host.hooks.get('execute.before')({ sessionID: 'root', id: 'a', tool: 'edit' });
    const event = completed('a', { content: 'DONE' });
    await host.hooks.get('execute.after')(event);
    assert.deepEqual(event.result, { content: 'DONE' });
    const answers = (await host.log()).filter(line => line.startsWith('answer|'));
    assert.deepEqual(answers, answer ? [answer] : []);
  } finally { await host.dispose(); }
});

test('context delivery needs an explicit valid option and a proven version', async () => {
  const { default: plugin } = await import('./index.js');
  const setup = (version, inject) => plugin.setup({ app: { version }, options: { channel: '/c', hookCommand: '/h', inject } });
  for (const [version, inject] of [['2.2.5', { timeoutMs: 5000 }], ['2.6.6', true], ['2.6.6', {}], ['2.6.6', { timeoutMs: 100 }], ['2.6.6', { timeoutMs: 5000, pullGeneration: '1' }]]) {
    await assert.rejects(setup(version, inject), /context needs a proven OpenCode version/);
  }
});

/** Replace the plugin's `execFile` until `mock.restoreAll`; `fake` also gets the real one. */
function replaceExecFile(fake) {
  const real = childProcess.execFile;
  mock.method(childProcess, 'execFile', (...call) => fake(real, ...call));
  syncBuiltinESMExports();
}

/** Undo `replaceExecFile`. */
function restoreExecFile() { mock.restoreAll(); syncBuiltinESMExports(); }

for (const [name, broken] of [
  ['throws at the start', () => { throw Object.assign(new Error('spawn ENOEXEC'), { code: 'ENOEXEC' }); }],
  ['starts without pipes', (real, command, args, options, callback) => { setImmediate(callback, Object.assign(new Error('spawn EMFILE'), { code: 'EMFILE' })); return {}; }],
]) test(`a hook that ${name} fails no tool, prompt or disposal, and delivery recovers`, { timeout: 20000 }, async () => {
  const host = await contextHost('2.6.6', reply('CONTEXT'), { timeoutMs: 10000 });
  try {
    await host.hooks.get('execute.before')({ sessionID: 'root', id: 'a', tool: 'edit' });
    replaceExecFile(broken);
    for (let call = 0; call < 70; call++) {
      const event = completed('a', { content: 'DONE' });
      await host.hooks.get('execute.after')(event);
      assert.deepEqual(event.result, { content: 'DONE' });
    }
    const prompt = { text: 'user text' };
    await host.hooks.get('prompt')({ sessionID: 'root', prompt });
    assert.deepEqual(prompt, { text: 'user text' });
    restoreExecFile();
    const event = completed('a', { content: 'DONE' });
    await host.hooks.get('execute.after')(event);
    assert.equal(event.result.content[0].text, 'DONE\n\nCONTEXT');
    replaceExecFile(broken);
  } finally { try { await host.dispose(); } finally { restoreExecFile(); } }
});

test('a hook that ignores signals and holds its output cannot outlast the deadline', { timeout: 30000 }, async () => {
  const host = await contextHost('2.6.6', `echo "pid|$$" >> "\${0%/*}/log"; trap '' TERM; i=0; while [ $i -lt 12 ]; do sleep 1; i=$((i+1)); done; ${reply('LATE')}`);
  try {
    await host.hooks.get('execute.before')({ sessionID: 'root', id: 'a', tool: 'edit' });
    const event = completed('a', { content: 'DONE' });
    const started = Date.now();
    await host.hooks.get('execute.after')(event);
    assert.ok(Date.now() - started < 8000, 'the call returned at its deadline');
    assert.deepEqual(event.result, { content: 'DONE' });
    const pid = Number((await host.log()).find(line => line.startsWith('pid|')).slice(4));
    const alive = () => { try { return process.kill(pid, 0); } catch { return false; } };
    while (alive() && Date.now() - started < 8000) await new Promise(resolve => setTimeout(resolve, 10));
    assert.ok(!alive(), 'the hook was killed');
  } finally { await host.dispose(); }
});

test('context requests are bounded, disposal waits for them and nothing starts afterwards', { timeout: 20000 }, async () => {
  const host = await contextHost('2.6.6', 'exit 1', { timeoutMs: 60000, pullGeneration: 9 });
  /** @type {Array<{stdout:EventEmitter,answer:string,exit:()=>void}>} Hooks that run until told to exit. */
  const held = [];
  try {
    await host.hooks.get('execute.before')({ sessionID: 'root', id: 'a', tool: 'edit' });
    replaceExecFile((real, command, args, options, callback) => {
      if (!args.includes('--pull-gen')) return real(command, args, options, callback);
      const child = { stdout: new EventEmitter(), answer: '', exit: () => callback(null, '', '') };
      child.stdin = new Writable({ write(bytes, encoding, done) { child.answer = bytes.toString(); done(); } });
      held.push(child);
      return child;
    });
    const events = Array.from({ length: 65 }, (_, index) => completed('call-' + index, { content: 'DONE' }));
    const calls = events.map(event => host.hooks.get('execute.after')(event));
    await calls[64];
    assert.equal(held.length, 64, 'the call over the limit asks for nothing');

    let disposed = false;
    const disposal = host.dispose().then(() => { disposed = true; });
    await new Promise(resolve => setTimeout(resolve, 100));
    assert.ok(!disposed, 'disposal waits for running requests');
    held[0].stdout.emit('data', JSON.stringify({ hookSpecificOutput: { additionalContext: 'CONTEXT' } }) + '\n');
    assert.equal(events[0].result.content[0].text, 'DONE\n\nCONTEXT');
    assert.equal(held[0].answer, 'applied\n');
    for (const child of held) child.exit();
    await Promise.all([...calls, disposal]);

    const late = completed('late', { content: 'DONE' });
    await host.hooks.get('execute.after')(late);
    assert.equal(held.length, 64, 'no request after disposal');
    assert.deepEqual(late.result, { content: 'DONE' });
  } finally { for (const child of held) child.exit(); restoreExecFile(); }
});

for (const end of ['interrupted', 'failed']) test(`an execution ${end} during a tool context request changes no result and confirms nothing`, { timeout: 20000 }, async () => {
  const host = await contextHost('2.6.6', `sleep 0.5; ${reply('LATE')}`, { timeoutMs: 10000 });
  try {
    await host.hooks.get('execute.before')({ sessionID: 'root', id: 'a', tool: 'edit' });
    const event = completed('a', { content: 'DONE' });
    const call = host.hooks.get('execute.after')(event);
    await new Promise(resolve => setTimeout(resolve, 100));
    host.publish({ type: `session.execution.${end}`, data: { sessionID: 'root' } });
    await call;
    // Past the moment the reply would have arrived.
    await new Promise(resolve => setTimeout(resolve, 700));
    assert.deepEqual(event.result, { content: 'DONE' });
    assert.deepEqual((await host.log()).filter(line => line.startsWith('answer|')), []);
    // A call that only finishes after the end is offered nothing; the next execution is served again.
    const count = (await host.log()).filter(line => line.includes('"PostToolUse"')).length;
    const late = completed('b', { content: 'DONE' });
    await host.hooks.get('execute.after')(late);
    assert.deepEqual(late.result, { content: 'DONE' });
    assert.equal((await host.log()).filter(line => line.includes('"PostToolUse"')).length, count);
    await host.hooks.get('execute.before')({ sessionID: 'root', id: 'c', tool: 'edit' });
    const next = completed('c', { content: 'DONE' });
    await host.hooks.get('execute.after')(next);
    assert.equal(next.result.content[0].text, 'DONE\n\nLATE');
  } finally { await host.dispose(); }
});

for (const restarted of [false, true]) test(`a context hook admitted after the execution ended ${restarted ? 'is left to the new execution' : 'is followed by another Stop'}`, { timeout: 20000 }, async () => {
  const host = await contextHost('2.6.6', 'exit 0', { timeoutMs: 10000, pullGeneration: 9 });
  /** @type {string[]} Lifecycle events in the order the daemon admits them. */
  const admitted = [];
  try {
    await host.hooks.get('execute.before')({ sessionID: 'root', id: 'a', tool: 'edit' });
    replaceExecFile((real, command, args, options, callback) => {
      let name;
      const finish = () => { admitted.push(name); callback(null, '', ''); };
      const stdin = new Writable({ write(bytes, encoding, done) {
        name = JSON.parse(bytes.toString()).hook_event_name;
        done();
        // The context request reaches the daemon late and cannot be recalled.
        if (args.includes('--pull-gen')) setTimeout(finish, 300); else finish();
      } });
      return { stdin, stdout: new EventEmitter(), kill: () => true };
    });
    const call = host.hooks.get('execute.after')(completed('a', { content: 'DONE' }));
    await new Promise(resolve => setTimeout(resolve, 100));
    host.publish({ type: 'session.execution.interrupted', data: { sessionID: 'root' } });
    await new Promise(resolve => setTimeout(resolve, 50));
    if (restarted) host.publish({ type: 'session.execution.started', data: { sessionID: 'root' } });
    await call;
    await new Promise(resolve => setTimeout(resolve, 100));
    assert.deepEqual(admitted, restarted ? ['Stop', 'OpenCodeActivity', 'PostToolUse'] : ['Stop', 'PostToolUse', 'Stop']);
  } finally { try { await host.dispose(); } finally { restoreExecFile(); } }
});

test('without the inject option nothing changes: no result hook, no offer, no compaction event', { timeout: 20000 }, async () => {
  const host = await contextHost('2.6.6', reply('CONTEXT'), null);
  try {
    assert.ok(!host.hooks.has('execute.after'));
    const prompt = { text: 'user text' };
    await host.hooks.get('prompt')({ sessionID: 'root', prompt });
    assert.deepEqual(prompt, { text: 'user text' });
    host.publish({ type: 'session.compaction.ended', data: { sessionID: 'root' } });
    await new Promise(resolve => setImmediate(resolve));
    host.publish({ type: 'session.execution.succeeded', data: { sessionID: 'root' } });
    while (!(await host.log()).some(line => line.includes('"Stop"'))) await new Promise(resolve => setTimeout(resolve, 10));
    assert.deepEqual((await host.log()).map(line => line.replace(/^.*"hook_event_name":"(\w+)".*$/, '$1')), ['SessionStart', 'OpenCodeActivity', 'Stop']);
    assert.ok((await host.log()).every(line => line.startsWith('/owned/channel opencode|')));
  } finally { await host.dispose(); }
});
