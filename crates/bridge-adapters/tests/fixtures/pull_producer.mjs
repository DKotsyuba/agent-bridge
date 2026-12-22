/** Stand-in Pull producer: answers with the session, call and role it was asked
 * for. A call id starting with `slow` is never answered. */
import { createInterface } from 'node:readline';

for await (const line of createInterface({ input: process.stdin })) {
  const { request_id, actor, native } = JSON.parse(line);
  if (native.tool_use_id?.startsWith('slow')) await new Promise(resolve => setTimeout(resolve, 60000));
  const text = `PULL[${native.session_id} ${native.tool_use_id ?? 'prompt'} ${actor.role}]`;
  process.stdout.write(JSON.stringify({ protocol: 'bridge.pull.v1', request_id, status: 'ok', items: [{ kind: 'probe', text }], diag: { code: 'ok', ms: 1 } }) + '\n');
  break;
}
process.exit(0);
