// Run with: node tests/test_console_home.cjs (no packages required).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const web = path.join(__dirname, '../bap-controlplane/internal/dashboardui/web');
const home = require(path.join(web, 'home.js'));
const freeze = require(path.join(web, 'freeze.js'));

// Home answers three questions, in this order, and freezing has its own page.
const page = fs.readFileSync(path.join(web, 'v4.html'), 'utf8');
const at = ['>Needs me<', '>Stopped<', '>Not covered<'].map((heading) => page.indexOf(heading));
assert.ok(at[0] > 0 && at[0] < at[1] && at[1] < at[2], 'Needs me, Stopped, Not covered');
assert.ok(page.includes('href="#freeze"') && /data-view="freeze"[^>]*>.*id="homeFreeze"/.test(page));

const steps = home.steps({ steps: [{ number: 1, title: '<img onerror=x>', counts: [{ label: 'machines', n: null }], missing: ['SIEM is not connected.'] }] });
assert.ok(steps.includes('not known') && !steps.includes('badge ok'), 'no step is marked passed');
assert.ok(!steps.includes('<img'));
assert.ok(home.steps(null).includes('could not be read'));
assert.ok(home.refusals(null, null).includes('could not be read'));
assert.ok(home.refusals([], []).includes('No recent refusals.'));
assert.ok(home.refusals([], [{ id: 'a', action: 'x', outcome: 'audit_only' }]).includes('Ran in audit mode: not stopped'));

assert.ok(home.needs({ count: 0, items: [] }).includes('Nothing needs you now.'));
for (const failed of [null, undefined]) {
  const html = home.needs(failed);
  assert.ok(html.includes('could not be read') && !html.includes('Nothing needs you now.'));
  assert.ok(home.stopped(failed).includes('could not be read'));
  assert.ok(home.notCovered(failed).includes('could not be read'));
}
const partial = home.needs({ count: 0, items: [], problem: 'Some waiting requests could not be read.' });
assert.ok(partial.includes('could not be read') && !partial.includes('Nothing needs you now.'));
const many = home.needs({ count: 7, items: [{ title: '<img src=x>', when: '2027-01-01T10:00:00Z', link: '#inbox/call/1' }] });
assert.ok(many.includes('&lt;img') && !many.includes('<img') && many.includes('href="#inbox/call/1"') && many.includes('6 more'));
assert.ok(home.stopped({ count: 0, items: [] }).includes('Nothing is stopped.'));
assert.ok(home.notCovered([{ title: 'No call limits', why: 'Any amount.', link: '#setup/limits' }]).includes('href="#setup/limits"'));

const unknown = freeze.freeze(null, true);
assert.ok(unknown.includes('could not be read') && !unknown.includes('No fleet freeze'));
assert.ok(!freeze.freeze({ kill_switch: false }, false).includes('<button'), 'a viewer cannot freeze');
assert.ok(!freeze.freeze({ kill_switch: true }, false).includes('<button'));
const ready = freeze.freeze({ kill_switch: false }, true);
assert.ok(ready.includes('id="freezeReason"') && ready.includes('Every agent on every machine stops'), 'it asks why and says what stops');

(async () => {
  const said = [], read = [], posted = [], elements = {};
  const shell = {
    confirm: () => true,
    post: (url, body) => { posted.push(body); return Promise.reject(new Error('HTTP 500: broken')); },
    getJSON: (url) => { read.push(url); return Promise.resolve({ kill_switch: false }); },
    say: (text) => said.push(text),
    epoch: () => 1,
    role: () => 'admin',
    $: (id) => (elements[id] = elements[id] || { innerHTML: '' }),
  };
  await freeze.setFreeze(shell, true, 'leaked key');
  assert.equal(posted[0].reason, 'leaked key');
  assert.ok(said[0].includes('HTTP 500'));
  assert.ok(read.includes('/api/v1/control/revocations'), 'the state shown is the server\'s');
})().catch((err) => { console.error(err); process.exit(1); });
