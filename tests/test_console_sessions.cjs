// Run with: node tests/test_console_sessions.cjs (no packages required).
const assert = require('node:assert/strict');
const path = require('node:path');
const sessions = require(path.join(__dirname, '../bap-controlplane/internal/dashboardui/web/sessions.js'));

const now = Date.parse('2026-12-30T12:00:00Z'), at = '2026-12-30T11:59:50Z';
const merged = sessions.merge({ sessions: [
  { session_id: 'sess-v3-1' }, { session_id: 's-sim', simulated: true },
  { session_id: 'managed', client_pid: 7, hostname: 'box', status: 'active', last_active_at: at },
  { session_id: 'observed-7', client_pid: 7, hostname: 'box', status: 'active', last_active_at: at },
  { session_id: 'done', status: 'closed', last_active_at: at },
] }, { activities: [{ session_id: 'done', timestamp: at, action_status: 'allowed' }] }, now);
const by = Object.fromEntries(merged.map(s => [s.session_id, s]));
assert.ok(!by['sess-v3-1'] && !by['s-sim'], 'simulated sessions are left out');
assert.equal(by['observed-7'].status, 'reconciled');
assert.equal(by['observed-7'].reconciled_to, 'managed');
assert.equal(by.done.status, 'closed', 'older activity reopens nothing');

assert.ok(!sessions.coverage(merged, false).includes('data-session-stop'));
assert.ok(sessions.coverage(merged, true).includes('data-session-stop="managed"'));

const bad = '<img onerror=x>';
const history = sessions.history({ gaps: ['no replies'], entries: [{ seq: 1, kind: 'action', time: at, attempted: bad, reason: bad, outcome: 'allowed' }] }, 'all');
assert.ok(history.includes('What this record cannot tell you') && history.includes('no replies'));
const review = sessions.review({ limits: ['only the retained log'], findings: [{ kind: 'x', severity: 'warn', detail: bad }] });
assert.ok(review.includes('What this review cannot see') && review.includes('only the retained log'));
const risky = sessions.risky([{ timestamp: at, full_command: bad, reason: bad, decision: 'audit_permitted' }]);
assert.ok(risky.includes('Flagged') && !risky.includes('Blocked'), 'audit mode did not stop it');
const cover = sessions.coverage(sessions.merge({ sessions: [{ session_id: bad, agent_name: bad, last_active_at: at }] }, {}, now), true);
for (const html of [history, review, risky, cover]) assert.ok(!html.includes('<img'), 'agent-controlled text is text');

(async () => {
  const said = [], read = [], elements = {};
  let epoch = 1, answer;
  const shell = {
    confirm: () => true,
    post: () => Promise.reject(new Error('HTTP 500: broken')),
    getJSON: url => { read.push(url); return url.includes('history') ? new Promise(resolve => { answer = resolve; }) : Promise.resolve({ sessions: [] }); },
    say: text => said.push(text),
    epoch: () => epoch,
    role: () => 'admin',
    $: id => (elements[id] = elements[id] || { innerHTML: '', textContent: '', open: false, showModal() { this.open = true; } }),
  };
  await sessions.stop(shell, 's-1');
  assert.ok(said[0].includes('HTTP 500'));
  assert.ok(read.includes('/api/v1/sessions'), 'the state is read again');

  const pending = sessions.openHistory(shell, 's-1');
  epoch++;
  const loading = elements.histBody.innerHTML;
  answer({ entries: [] });
  await pending;
  assert.equal(elements.histBody.innerHTML, loading, 'a late history is dropped');
})().catch(err => { console.error(err); process.exit(1); });
