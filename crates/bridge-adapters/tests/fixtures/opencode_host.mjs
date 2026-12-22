/** Stand-in OpenCode host for `opencode_inject.rs`: loads real plugins into this
 * process and drives their native hooks with the call order, sequential handlers
 * and copied events observed in OpenCode 2.3.0 and 2.6.6. No model or network.
 *
 * `argv[2]` is `{version, directory, children, plugins: [{path, options}]}`, where
 * `children` maps child session ids to their parent. Each stdin line is one
 * request with an `n` that its reply line repeats; requests overlap freely:
 * `{op:'tool', session, id, tool, input, write?, codemode?}` runs one tool call
 * (`write: {path, content}` is its effect) and returns its final `result`,
 * `{op:'prompt', session, text}` returns the final `prompt`, and
 * `{op:'event', type, session}` publishes one native event. */
import { writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline';

const { version, directory, children, plugins } = JSON.parse(process.argv[2]);
/** @type {Map<string,Array<(event:object)=>Promise<void>>>} Handlers in registration order. */
const handlers = new Map();
/** @type {Set<(event:object)=>void>} Live event subscriptions. */
const feeds = new Set();

/** Register one native handler. */
async function hook(name, handler) {
  handlers.set(name, [...handlers.get(name) ?? [], handler]);
  return { dispose: async () => { handlers.set(name, handlers.get(name).filter(other => other !== handler)); } };
}

/** Run the handlers of one native point one after another, like OpenCode. */
async function trigger(name, event) {
  for (const handler of handlers.get(name) ?? []) await handler(event);
}

/** One subscription that yields every later event. */
function subscribe() {
  const queue = [];
  let wake = () => {};
  feeds.add(event => { queue.push(event); wake(); });
  return { async *[Symbol.asyncIterator]() {
    for (;;) {
      while (queue.length) yield queue.shift();
      await new Promise(resolve => { wake = resolve; });
    }
  } };
}

for (const { path, options } of plugins) {
  const { default: plugin } = await import(path);
  await plugin.setup({
    app: { version }, options, location: { directory },
    session: { hook, get: async ({ sessionID }) => ({ id: sessionID, parentID: children[sessionID], location: { directory } }) },
    tool: { hook },
    event: { subscribe },
  });
}

/** Execute one request. */
async function run({ op, session: sessionID, id, tool, input = {}, write, codemode, text, type }) {
  if (op === 'event') { for (const feed of feeds) feed({ type, data: { sessionID } }); return {}; }
  if (op === 'prompt') {
    const event = { sessionID, messageID: 'msg-' + id, prompt: { text } };
    await trigger('prompt', event);
    return { prompt: event.prompt };
  }
  const call = { tool, sessionID, messageID: 'msg', id, input, ...(codemode ? { codemode } : {}) };
  await trigger('execute.before', { ...call });
  if (write) writeFileSync(write.path, write.content);
  const event = { ...call, status: 'completed', result: { output: { native: true }, content: [{ type: 'text', text: 'NATIVE' }] } };
  await trigger('execute.after', event);
  return { result: event.result };
}

for await (const line of createInterface({ input: process.stdin })) {
  const { n, ...request } = JSON.parse(line);
  run(request).then(reply => ({ n, ...reply }), error => ({ n, error: String(error) }))
    .then(reply => process.stdout.write(JSON.stringify(reply) + '\n'));
}
process.exit(0);
