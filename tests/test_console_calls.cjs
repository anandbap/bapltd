// Run with: node tests/test_console_calls.cjs (no packages required).
const assert = require('node:assert/strict');
const path = require('node:path');
const calls = require(path.join(__dirname, '../bap-controlplane/internal/dashboardui/web/calls.js'));

const call = { id: 'g-1', time: '2026-12-30T10:00:00Z', kind: 'api', agent: 'orders-agent', instance_id: 'i-7f3',
  action: 'HTTP:POST', resource: '/orders/1001/refund', outcome: 'refused', session_id: 's1', user_prompt: 'SECRET' };

const row = calls.row(call);
for (const want of ['orders-agent', 'HTTP:POST', '/orders/1001/refund', 'Refused', 'data-call="g-1"']) assert.ok(row.includes(want), want);
assert.ok(!row.includes('SECRET'), 'a row holds no prompt text');

const words = { allowed: 'Allowed', refused: 'Refused', granted_unused: 'Granted, not used', approval_pending: 'Waiting for approval',
  audit_only: 'Ran in audit mode', failed: 'Failed', unclassified: 'Not evaluated', something_new: 'Not evaluated' };
for (const [outcome, word] of Object.entries(words)) assert.equal(calls.outcomeText(outcome), word);

const refused = { call, who: { identity: 'instance', instance: 'i-7f3', definition: 'orders-agent', assurance: 'process' },
  on_behalf_of: {}, allowed: {}, authorized_by: { policy: 'deny' }, did: { requested: 'HTTP:POST /orders/1001/refund', decision: 'refused' },
  evidence: { log_chain: 'intact', resource_log: 'not checked', siem: 'not connected', revoke: ['instance'] }, events: [] };
const panel = calls.panel(refused);
const labels = ['Who acted', 'On behalf of', 'Allowed to', 'Authorized by', 'Did', 'Prove / stop', 'Prompt'];
const at = labels.map(label => panel.indexOf('<dt>' + label + '</dt>'));
assert.ok(at.every((i, n) => i >= 0 && (n === 0 || i > at[n - 1])), 'the six answers, then the prompt, in order: ' + at);
for (const want of ['nothing', 'nobody', 'unknown', 'SIEM: not connected', 'data-revoke="instance"', 'data-reveal="s1"']) assert.ok(panel.includes(want), want);
assert.ok(!panel.includes('data-revoke="grant"'), 'only what is still live can be revoked');
assert.ok(!panel.includes('SECRET'));

const hook = calls.panel({ ...refused, call: { ...call, session_id: '' }, who: { identity: 'session label only' } });
assert.ok(hook.includes('session label only'));
assert.ok(!hook.includes('data-reveal'), 'no session, nothing to reveal');

const hostile = calls.row({ ...call, resource: '<img onerror=x>' }) + calls.panel({ ...refused, allowed: { action: '<img onerror=x>' } });
assert.ok(!hostile.includes('<img'), 'values are escaped');

const ruled = calls.panel({ ...refused, authorized_by: { policy: 'allow', rule: 'rule: a b c, added by w' } });
assert.ok(ruled.includes('rule: a b c') && !ruled.includes('rule: rule:'), 'the rule is named once');
assert.ok(panel.includes('rule: none'));

const revoked = calls.panel({ ...refused, call: { ...call, uses: 2, revoked_by: 'admin token' }, who: { identity: 'instance', enrolled_to: 'a@x.test' } });
for (const want of ['grant revoked by admin token', 'used 2 times', 'machine enrolled to a@x.test']) assert.ok(revoked.includes(want), want);
assert.ok(calls.row({ ...call, uses: 2 }).includes('×2'));

for (const [tier, word] of [['enterprise', 'Enterprise identity'], ['local', 'Local identity']]) {
  assert.ok(calls.panel({ ...refused, who: { ...refused.who, identity_tier: tier } }).includes(word), word);
}
assert.ok(!panel.includes('Enterprise identity') && !panel.includes('Local identity'), 'no tier, none claimed');

console.log('console calls: ok');
