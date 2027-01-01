// Run with: node tests/test_console_assurance.cjs (no packages required).
const assert = require('node:assert/strict');
const path = require('node:path');
const assurance = require(path.join(__dirname, '../bap-controlplane/internal/dashboardui/web/assurance.js'));

const words = {
  missing: 'Missing', not_covered: 'Not covered', failing: 'Failing', not_verified: 'In source, not verified',
  verified: 'Verified on this deployment', test_passed: 'Passed in a test', partly_verified: 'Partly verified',
  partly_tested: 'Partly passed in a test', something_new: 'Not verified',
};
for (const [state, word] of Object.entries(words)) assert.equal(assurance.stateText(state), word, state);

const report = (state, checks, runs = []) => ({ release: 'v1 abc', log_chain: 'intact', runs,
  requirements: [{ id: 'R3', title: 'Short-lived credentials', state, checks }] });

const none = assurance.page(report('not_verified', [{ id: 'c', title: 'Expires', state: 'not_run' }]));
assert.ok(none.includes('No verification run has been recorded. Run scripts/scorecard_demo.py.'));
assert.ok(!none.includes('badge ok'), 'nothing is green without a run');
assert.ok(none.includes('Not run'));

const gap = assurance.page(report('partly_verified', [
  { id: 'c', title: 'Expires', state: 'verified', time: '2026-12-30T10:00:00Z', release: 'v1 abc', rig: 'test rig', ms: 12,
    evidence: [{ grant_id: 'grant-1' }, { instance_id: 'i1' }] },
  { id: 'h', title: 'Host credential', state: 'not_covered', gap: 'The workstation credential lasts a year.' },
]));
for (const want of ['The workstation credential lasts a year.', 'Passed here', 'No check', 'data-call="g-grant-1"', 'measured by the script: 12 ms',
  'test rig', 'v1 abc', 'Partly verified']) assert.ok(gap.includes(want), want);
assert.equal(gap.split('data-call=').length, 2, 'only a grant has a call to open');

const elsewhere = assurance.page(report('test_passed', [{ id: 'c', title: 'Expires', state: 'test_passed' }]));
assert.ok(elsewhere.includes('Passed in a test') && !elsewhere.includes('badge ok'), 'a test pass is not green');

const odd = assurance.page(report('something_new', [{ id: 'c', title: '<img onerror=x>', state: 'something_new', detail: '<img onerror=y>' }]));
assert.ok(!odd.includes('<img'), 'values are escaped');
assert.ok(odd.includes('Not verified') && !odd.includes('badge ok'));

const ran = assurance.page(report('verified', [], [{ time: '2026-12-30T10:00:00Z', by: 'admin token', script: 'scorecard_demo.py', rig: 'r', release: 'v1 abc', passed: 20, total: 21 }]));
assert.ok(ran.includes('20 of 21 passed') && ran.includes('admin token') && !ran.includes('No verification run'));
assert.ok(assurance.page({ ...report('verified', []), log_chain: 'broken' }).includes('log chain is broken'));

const said = 'Reported by the script; the log cannot confirm it.';
assert.ok(assurance.page(report('verified', [{ id: 'c', title: 'Refused', state: 'verified', expect: 'report' }])).includes(said));
assert.ok(!gap.includes(said));

console.log('console assurance: ok');
