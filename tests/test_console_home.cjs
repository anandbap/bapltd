// Run with: node tests/test_console_home.cjs (no packages required).
const assert = require('node:assert/strict');
const path = require('node:path');
const home = require(path.join(__dirname, '../bap-controlplane/internal/dashboardui/web/home.js'));

const steps = home.steps({ steps: [{ number: 1, title: '<img onerror=x>', counts: [{ label: 'machines', n: null }], missing: ['SIEM is not connected.'] }] });
assert.ok(steps.includes('not known') && !steps.includes('badge ok'), 'no step is marked passed');
assert.ok(!steps.includes('<img'));
assert.ok(home.steps(null).includes('could not be read'));
assert.ok(home.refusals(null, null).includes('could not be read'));
assert.ok(home.waiting(null).includes('could not be read'));
const unknown = home.freeze(null, true);
assert.ok(unknown.includes('could not be read') && !unknown.includes('No fleet freeze'));
assert.ok(!home.freeze({ kill_switch: false }, false).includes('<button'), 'a viewer cannot freeze');
assert.ok(!home.freeze({ kill_switch: true }, false).includes('<button'));
assert.ok(home.refusals([], []).includes('No recent refusals.'));
assert.ok(home.refusals([], [{ id: 'a', action: 'x', outcome: 'audit_only' }]).includes('Ran in audit mode: not stopped'));

(async () => {
  const said = [], read = [], elements = {};
  const shell = {
    confirm: () => true,
    post: () => Promise.reject(new Error('HTTP 500: broken')),
    getJSON: url => { read.push(url); return Promise.resolve({ kill_switch: false }); },
    say: text => said.push(text),
    epoch: () => 1,
    role: () => 'admin',
    $: id => (elements[id] = elements[id] || { innerHTML: '' }),
  };
  await home.setFreeze(shell, true);
  assert.ok(said[0].includes('HTTP 500'));
  assert.ok(read.includes('/api/v1/control/revocations'), 'the state shown is the server\'s');
})().catch(err => { console.error(err); process.exit(1); });
