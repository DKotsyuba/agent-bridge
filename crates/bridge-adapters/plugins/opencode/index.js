/** First-party OpenCode lifecycle, protected native MCP projection and, when the
 * `inject` option asks for it, the only delivery of context into a session.
 * Native input remains owned by the launcher. No inference, credentials or
 * model-progress polling occurs here, and the user's prompt text never changes.
 *
 * Context has two native points: a completed tool result and an admitted prompt.
 * OpenCode gives plugins no writable point at session start, on resume or after
 * compaction, so those are unsupported rather than emulated with a message. */
import { execFile } from 'node:child_process';
import { createConnection } from 'node:net';
import { createHash } from 'node:crypto';
import { join } from 'node:path';

/** @type {number} Maximum retained lifecycle operations before invalidation. */
const MAX_PENDING = 64;
/** @type {number} Maximum native parent associations retained per process. */
const MAX_SESSIONS = 4096;
/** Exact inspected native lifecycle/executor contracts; no version or host spoofing. */
const NATIVE_VERSIONS = new Set(['2.0.28', '2.2.5', '2.3.0', '2.6.6']);
/** Versions whose tool-result and prompt context points were proven to reach the model. */
const INJECT_VERSIONS = new Set(['2.3.0', '2.6.6']);
/** @type {number} Largest context reply line read from the hook, in bytes. */
const MAX_REPLY = 512 * 1024;

/** Check a native identifier, never a display label.
 * @param {unknown} value Native session/call id. @returns {boolean} Bounded and control-free. */
function identifier(value) {
  return typeof value === 'string' && value.length > 0 && Buffer.byteLength(value) <= 256 && !/[\u0000-\u001f\u007f]/.test(value);
}

/** Add context after a completed tool's own result. The model reads `content`, or
 * `output` when there is no content; a string `output` also feeds the interface.
 * @param {{content?:string|Array<{type:string,text?:string}>,output?:unknown}} result Native result.
 * @param {string} context Bridge context. @returns {object} A new result; the original stays unchanged. */
function withContext(result, context) {
  const { output } = result;
  let content = result.content;
  if (!content?.length && output !== undefined) content = typeof output === 'string' ? output : JSON.stringify(output);
  const parts = typeof content === 'string' ? [{ type: 'text', text: content }] : [...content ?? []];
  const last = parts.findLastIndex(part => part.type === 'text');
  if (last < 0) parts.push({ type: 'text', text: context });
  else parts[last] = { ...parts[last], text: parts[last].text + '\n\n' + context };
  return { ...result, content: parts, ...(typeof output === 'string' ? { output: output + '\n\n' + context } : {}) };
}

/** Attach context to an admitted prompt as an inline text file, which OpenCode shows
 * to the model and keeps with the message. The text itself stays byte-identical,
 * because native input receipts compare it.
 * @param {{files?:Array<object>}} prompt Native prompt. @param {string} context Bridge context. */
function attachContext(prompt, context) {
  const uri = 'data:text/plain;base64,' + Buffer.from(context).toString('base64');
  prompt.files = [...prompt.files ?? [], { uri, name: 'agent-bridge-context.txt', description: 'Agent Bridge context' }];
}

/** @type {{id:string,setup:(ctx:object)=>Promise<()=>Promise<void>>}} Native plugin entrypoint. */
export default {
  id: 'agent-bridge',
  /** Observe genuine native prompt/tool/execution events, preserving their order.
   * @param {import('@opencode/plugin').Context} ctx Pinned native context with operator-owned options.
   * @returns {Promise<() => Promise<void>>} Disposer that makes readiness unknown.
   * @throws {Error} Before attaching for unsupported versions or component paths. */
  async setup(ctx) {
    const { channel, hookCommand, contextDirectory, mcpServers = [], inject } = ctx.options;
    if (!Array.isArray(mcpServers) || mcpServers.some(name => !identifier(name)) || (mcpServers.length && (typeof contextDirectory !== 'string' || !contextDirectory.startsWith('/')))) throw new Error('Invalid managed native MCP projection');
    if (!NATIVE_VERSIONS.has(ctx.app.version) || typeof channel !== 'string' || !channel.startsWith('/') || typeof hookCommand !== 'string' || !hookCommand.startsWith('/')) {
      throw new Error('Agent Bridge requires the pinned lifecycle contract and absolute component paths');
    }
    if (inject !== undefined && (!INJECT_VERSIONS.has(ctx.app.version) || !Number.isInteger(inject?.timeoutMs) || inject.timeoutMs < 1600 || inject.timeoutMs > 600000
      || (inject.pullGeneration !== undefined && (!Number.isSafeInteger(inject.pullGeneration) || inject.pullGeneration < 0)))) {
      throw new Error('Agent Bridge context needs a proven OpenCode version, timeoutMs 1600..600000 and a decimal pullGeneration');
    }
    /** @type {Map<string,{child:boolean}>} Actual immutable native parent associations. */
    const sessions = new Map();
    /** @type {Promise<void>} Ordered hook work, never a model-input scheduler. */
    let serial = Promise.resolve();
    /** @type {number} Retained operations. */
    let pending = 0;
    /** @type {boolean} No new work after disposal or a native feed gap. */
    let active = true;
    /** @type {boolean} One queued invalidation replaces unbounded buffering; re-armed once it settles. */
    let overflow = false;

    /** @type {Map<Promise<void>,{kind:string,sessionID:string,cancel:()=>void}>} Context requests still running. */
    const contexts = new Map();
    /** @type {Map<string,symbol>} Sessions whose latest execution has ended, one mark per end.
     * A started execution, admitted prompt or beginning tool call removes the mark. */
    const ended = new Map();

    /** Run the hook client without a shell or credentials. It always settles, at `timeout`
     * at the latest: a hook that cannot start (no descriptors, not executable), ignores
     * signals or leaves its output open is a lost observation, never a failed native call.
     * @param {string[]} offer Extra hook arguments. @param {number} timeout Hard bound in ms, after which the hook is killed.
     * @param {number} maxBuffer Output bound in bytes. @param {(child:import('node:child_process').ChildProcess)=>void} talk Exchange with the started hook.
     * @returns {Promise<void>} Hook exit, failed start or the deadline; never rejects. */
    function run(offer, timeout, maxBuffer, talk) {
      return new Promise(resolve => {
        const deadline = setTimeout(resolve, timeout);
        const settle = () => { clearTimeout(deadline); resolve(); };
        try {
          const child = execFile(hookCommand, [channel, 'opencode', ...offer], { timeout, killSignal: 'SIGKILL', maxBuffer }, settle);
          // Without descriptors there are no pipes; that is a failed start as well.
          child.stdin.on('error', () => {});
          talk(child);
        } catch { settle(); }
      });
    }

    /** Send one observation to the hook client.
     * @param {object} payload Lifecycle/native call metadata, never tool arguments or prompt text.
     * @returns {Promise<void>} Fail-open observation; never retries message effects. */
    function hook(payload) {
      return run([], 5000, 65536, child => { child.stdin.end(JSON.stringify(payload)); });
    }

    /** Ask Bridge for the context of one native point and hand it to the session. The
     * hook confirms delivery only after `applied`, written once `apply` has returned;
     * closing its input instead leaves the outcome unknown. At `timeoutMs` the hook is
     * killed and its output dropped, so nothing is applied after the native point.
     * Cancelling does the same at once: Bridge keeps a message whose reply had not
     * left it, and records an unknown outcome otherwise.
     * @param {object} payload Native metadata. @param {(context:string)=>void} apply Synchronous native mutation.
     * @returns {{done:Promise<void>,cancel:()=>void}} Fail-open completion within `timeoutMs`, and its cancellation. */
    function requestContext(payload, apply) {
      const offer = inject.pullGeneration === undefined ? [] : ['--pull-gen', String(inject.pullGeneration)];
      /** @type {string|undefined} Bytes before the first line end; undefined once answered or settled. */
      let reply = '';
      /** @type {()=>void} Kills the started hook; a no-op before it starts. */
      let kill = () => {};
      const done = run(offer, inject.timeoutMs, MAX_REPLY, child => {
        kill = () => { child.kill?.('SIGKILL'); child.stdout.destroy?.(); };
        child.stdout.on('data', chunk => {
          if (reply === undefined) return;
          reply += chunk;
          const end = reply.indexOf('\n');
          if (end < 0) return;
          let answer = '';
          try {
            const context = JSON.parse(reply.slice(0, end)).hookSpecificOutput.additionalContext;
            if (typeof context === 'string' && context) { apply(context); answer = 'applied\n'; }
          } catch { /* Unconfirmed: the original result or prompt stays in place. */ }
          reply = undefined;
          child.stdin.end(answer);
        });
        child.stdin.write(JSON.stringify(payload) + '\n');
      }).finally(() => { reply = undefined; });
      return { done, cancel: () => { if (reply !== undefined) { reply = undefined; kill(); } } };
    }

    /** Record that a session's execution ended. An interrupted or failed one takes
     * no more context, so its running tool requests are cancelled. A prompt request
     * belongs to the execution that prompt starts and keeps running.
     * @param {string} sessionID Native actor id. @param {boolean} abandoned Interrupted or failed. */
    function endExecution(sessionID, abandoned) {
      if (!sessions.has(sessionID)) return;
      ended.set(sessionID, Symbol('ended'));
      if (abandoned) for (const request of contexts.values()) {
        if (request.sessionID === sessionID && request.kind === 'PostToolUse') request.cancel();
      }
    }

    /** Offer one native context point of a bound session. Requests of parallel calls
     * overlap, so a slow producer delays only its own call. A tool call of an ended
     * execution is offered nothing. Bridge may admit a request's hook event after the
     * `Stop` of an execution that ended while it ran, which would leave the session
     * marked active, so another `Stop` follows unless a new execution has begun.
     * @param {'PostToolUse'|'UserPromptSubmit'} kind Normalized event. @param {string} sessionID Native actor id.
     * @param {object} call Native call metadata only. @param {(context:string)=>void} apply Synchronous native mutation.
     * @returns {Promise<void>} Fail-open completion. */
    async function offerContext(kind, sessionID, call, apply) {
      const actor = sessions.get(sessionID);
      if (!active || !actor || contexts.size >= MAX_PENDING || (kind === 'PostToolUse' && ended.has(sessionID))) return;
      const before = ended.get(sessionID);
      const { done, cancel } = requestContext({ hook_event_name: kind, session_id: sessionID, ...(actor.child ? { agent_id: sessionID } : {}), ...call }, apply);
      contexts.set(done, { kind, sessionID, cancel });
      try { await done; } finally { contexts.delete(done); }
      const now = ended.get(sessionID);
      // Not awaited: the native call does not wait for the observation.
      if (now && now !== before) void observe('Stop', sessionID);
    }

    /** Read immutable native parent facts. A timeout only discards metadata;
     * it is never used as cancellation of an input operation.
     * @param {string} sessionID Actual native id. @returns {Promise<{child:boolean}>} Parent association. */
    async function identity(sessionID) {
      const retained = sessions.get(sessionID);
      if (retained) return retained;
      if (sessions.size >= MAX_SESSIONS) throw new Error('Agent Bridge session capacity');
      let timer;
      try {
        const reply = await Promise.race([ctx.session.get({ sessionID }), new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('native metadata unavailable')), 1000); })]);
        const info = reply?.data ?? reply;
        if (info?.id !== sessionID || (info.parentID != null && !identifier(info.parentID))) throw new Error('native identity mismatch');
        const found = { child: info.parentID != null };
        sessions.set(sessionID, found);
        await hook({ hook_event_name: 'SessionStart', session_id: sessionID, ...(found.child ? { agent_id: sessionID } : {}), source: 'opencode' });
        return found;
      } finally { clearTimeout(timer); }
    }

    /** Invalidate retained actors on a local feed gap, never claiming idle.
     * @returns {Promise<void>} Bounded hook children without native model work. */
    async function invalidate() {
      for (const [sessionID, actor] of sessions) await hook({ hook_event_name: 'OpenCodeUnknown', session_id: sessionID, ...(actor.child ? { agent_id: sessionID } : {}) });
    }

    /** Queue one genuine observation; reject invalid ids and bound pending work. A
     * rejected excess observation queues one invalidation; every arrival is
     * rejected until it settles, so nothing queues behind it and restores
     * readiness it has just made unknown. A later separated overload may queue another.
     * @param {string} kind Normalized event. @param {string} sessionID Native actor id.
     * @param {{tool_use_id?:string,tool_name?:string,source?:string}} [call={}] Native call metadata only.
     * @returns {Promise<void>} Fail-open observation, without an input effect. */
    function observe(kind, sessionID, call = {}) {
      if (!active || !identifier(sessionID)) return Promise.resolve();
      if (overflow || pending >= MAX_PENDING) {
        if (!overflow) { overflow = true; serial = serial.then(invalidate).catch(() => {}).finally(() => { overflow = false; }); }
        return Promise.resolve();
      }
      pending++;
      const next = serial.then(async () => {
        if (!active) return;
        const actor = await identity(sessionID);
        await hook({ hook_event_name: kind, session_id: sessionID, ...(actor.child ? { agent_id: sessionID } : {}), ...call });
        if (kind === 'SessionEnd') { sessions.delete(sessionID); ended.delete(sessionID); }
      }).catch(() => {}).finally(() => { pending--; });
      serial = next;
      return next;
    }

    /** @type {Map<string,Promise<void>>} Per-server lanes preserve native executor permission checks. */
    const lanes = new Map();
    /** @type {Map<string,number>} Native calls admitted per server, including queued calls. */
    const depth = new Map();
    /** @type {Set<string>} An unresolved context cleanup fails later calls closed. */
    const blocked = new Set();
    /** Submit actual protected ToolContext from this native process; the proxy checks
     * our kernel PID, UID and birth. Nothing comes from model identity arguments.
     * @param {string} server Original namespace. @param {{op:'begin',context:{session_id:string,call_id:string,tool:string,arguments:Record<string,unknown>}}|{op:'end',call_id:string}} request Control payload.
     * @returns {Promise<void>} Exact acknowledgement; refusal/timeout never starts a tool. */
    function nativeContext(server, request) {
      const digest = createHash('sha256').update(server).digest('hex').slice(0, 20);
      const path = join(contextDirectory, 'mcp-' + process.pid + '-' + digest + '.sock');
      const payload = JSON.stringify({ server, ...request }) + '\n';
      if (Buffer.byteLength(payload) > 16 * 1024 * 1024) return Promise.reject(new Error('Native MCP frame exceeds the host limit'));
      return new Promise((resolve, reject) => {
        const socket = createConnection(path); let bytes = '';
        socket.setTimeout(5000, () => socket.destroy(new Error('Native MCP control deadline')));
        socket.on('error', () => reject(new Error('Native MCP control unavailable')));
        socket.on('connect', () => socket.write(payload));
        socket.on('data', chunk => {
          bytes += chunk;
          if (bytes.length > 1024) return socket.destroy(new Error('Native MCP control response exceeds bound'));
          const end = bytes.indexOf('\n'); if (end < 0) return;
          socket.destroy();
          try { if (JSON.parse(bytes.slice(0, end)).ok !== true) throw new Error('Native MCP context refused'); resolve(); }
          catch { reject(new Error('Native MCP context refused')); }
        });
        socket.on('end', () => { if (!bytes.includes('\n')) reject(new Error('Native MCP control closed without acknowledgement')); });
      });
    }
    /** @type {Map<string,string>} Frozen configured namespaces indexed by native normalization. */
    const nativeServers = new Map(mcpServers.map(server => [server.replace(/[^a-zA-Z0-9_-]/g, '_'), server]));
    /** @type {Map<string,string>} Actual native MCP registry IDs mapped to Bridge hook classification.
     * The mapping uses protected definitions, never parses a model-supplied name. */
    const nativeCalls = new Map();
    /** @type {WeakSet<Function>} Executor wrappers already projected by this plugin. */
    const wrapped = new WeakSet();
    /** @type {{dispose:()=>Promise<void>}|undefined} Owned native tool transformation subscription. */
    const transport = mcpServers.length ? await ctx.tool.transform(editor => {
      nativeCalls.clear();
      for (const tool of editor.list()) {
        const server = nativeServers.get(tool.options?.namespace);
        if (!server) continue;
        nativeCalls.set(tool.id, 'mcp__' + tool.options.namespace + '__' + tool.name.replace(/[^a-zA-Z0-9_-]/g, '_'));
        if (wrapped.has(tool.execute)) continue;
        const original = tool.execute;
        /** Preserve original permission checks, schema, output and errors. Only the
         * actual executor's matching MCP wire request receives native metadata.
         * @param {Record<string,unknown>} input Original decoded arguments. @param {{sessionID:string,id:string}} context Protected ToolContext; all other native fields pass unchanged.
         * @returns {Promise<object>} Unchanged original result; never re-executes a tool. */
        const execute = async (input, context) => {
          const pending = depth.get(server) ?? 0;
          if (pending >= MAX_PENDING) throw new Error('Native MCP capacity unavailable');
          depth.set(server, pending + 1);
          const previous = lanes.get(server) ?? Promise.resolve(); let release;
          const completed = new Promise(resolve => { release = resolve; });
          const tail = previous.then(() => completed); lanes.set(server, tail);
          await previous;
          try {
            if (!active || blocked.has(server) || !identifier(context.sessionID) || !identifier(context.id)) throw new Error('Native MCP context unavailable');
            try {
              await nativeContext(server, { op: 'begin', context: { session_id: context.sessionID, call_id: context.id, tool: tool.name, arguments: input ?? {} } });
              return await original(input, context);
            }
            finally {
              try { await nativeContext(server, { op: 'end', call_id: context.id }); }
              catch { blocked.add(server); }
            }
          } finally { release(); const remaining = depth.get(server) - 1; if (remaining) depth.set(server, remaining); else depth.delete(server); if (lanes.get(server) === tail) lanes.delete(server); }
        };
        wrapped.add(execute); editor.update(tool.id, entry => { entry.execute = execute; });
      }
    }) : undefined;
    const prompt = await ctx.session.hook('prompt', async event => {
      ended.delete(event.sessionID);
      await observe('OpenCodeActivity', event.sessionID);
      if (inject) await offerContext('UserPromptSubmit', event.sessionID, {}, context => attachContext(event.prompt, context));
    });
    /** @type {Set<string>} Running code-mode calls. Their nested results return to code, not
     * to the model; 2.3.0 marks a nested call only by the outer `execute` call's id. */
    const codeCalls = new Set();
    const tool = await ctx.tool.hook('execute.before', event => {
      ended.delete(event.sessionID);
      if (inject && event.tool === 'execute') codeCalls.add(event.id);
      return identifier(event.id) && identifier(event.tool)
        ? observe('PreToolUse', event.sessionID, { tool_use_id: event.id, tool_name: nativeCalls.get(event.tool) ?? event.tool }) : observe('OpenCodeUnknown', event.sessionID);
    });
    /** @type {{dispose:()=>Promise<void>}|undefined} Completed-result context point. */
    const result = inject ? await ctx.tool.hook('execute.after', async event => {
      const nested = event.codemode === true || (event.tool !== 'execute' && codeCalls.has(event.id));
      if (event.tool === 'execute') codeCalls.delete(event.id);
      if (nested || event.status !== 'completed' || !identifier(event.id) || !identifier(event.tool)) return;
      await offerContext('PostToolUse', event.sessionID, { tool_use_id: event.id, tool_name: nativeCalls.get(event.tool) ?? event.tool },
        context => { event.result = withContext(event.result, context); });
    }) : undefined;
    const events = await ctx.event.subscribe();
    const iterator = events[Symbol.asyncIterator]();
    /** @type {()=>void} Ends the one currently pending read, or a no-op between reads. */
    let stopFeed = () => {};
    /** @type {Promise<void>|undefined} Shared final drain and invalidation. */
    let finalization;
    /** Drain accepted work and invalidate retained actors exactly once.
     * @returns {Promise<void>} Completion shared by feed loss and disposal. */
    function finalize() {
      active = false;
      return finalization ??= Promise.all([serial, ...contexts.keys()]).then(invalidate);
    }
    /** @type {Promise<void>} Owned local native subscription; no progress polling. */
    const feed = (async () => {
      while (active) {
        /** @type {()=>void} Cancellation owned only by this pending read. */
        let cancel;
        /** @type {Promise<{done:boolean}>} Per-read cancellation; settled races can be collected. */
        const stopped = new Promise(resolve => { cancel = () => resolve({ done: true }); });
        stopFeed = cancel;
        let value;
        try { value = await Promise.race([iterator.next(), stopped]); }
        finally { if (stopFeed === cancel) stopFeed = () => {}; }
        if (value.done) break;
        const event = value.value;
        const sessionID = event.data?.sessionID ?? event.data?.info?.id;
        if (!identifier(sessionID)) continue;
        if (event.type === 'session.created') await observe('OpenCodeUnknown', sessionID);
        else if (event.type === 'session.execution.started' || (event.type === 'session.status' && ['busy', 'retry'].includes(event.data?.status?.type))) {
          ended.delete(sessionID);
          await observe('OpenCodeActivity', sessionID);
        } else if (['session.execution.succeeded', 'session.execution.failed', 'session.execution.interrupted'].includes(event.type)) {
          endExecution(sessionID, event.type !== 'session.execution.succeeded');
          await observe('Stop', sessionID);
        }
        else if (inject && event.type === 'session.compaction.ended') await observe('SessionStart', sessionID, { source: 'compact' });
        else if (event.type === 'session.deleted') await observe('SessionEnd', sessionID);
      }
    })().catch(() => {}).finally(async () => { if (active) await finalize(); });
    /** @type {Promise<void>|undefined} One disposal shared by repeated callers. */
    let cleanup;
    /** Attempt every cleanup stage, awaiting native return, feed completion,
     * serialized work and exactly one final invalidation before settling.
     * @returns {Promise<void>} Shared completion; no cleanup continues afterwards.
     * @throws {unknown} First stage failure, only after every stage settles. */
    return () => cleanup ??= (async () => {
      active = false;
      stopFeed();
      /** @type {{error:unknown}|undefined} First cleanup failure, surfaced after all stages. */
      let failure;
      for (const stage of [() => transport?.dispose(), () => prompt.dispose(), () => tool.dispose(), () => result?.dispose(), () => iterator.return?.(), () => feed, finalize]) {
        try { await stage(); } catch (error) { failure ??= { error }; }
      }
      if (failure) throw failure.error;
    })();
  },
};
