// Run with: node tests/test_console_machines.cjs (no packages required).
const assert = require('node:assert/strict');
const path = require('node:path');
const machines = require(path.join(__dirname, '../bap-controlplane/internal/dashboardui/web/machines.js'));

const now = Date.parse('2026-12-30T12:00:00Z');
const fresh = '2026-12-30T11:59:00Z', old = '2026-12-30T11:00:00Z';
assert.equal(machines.state({ status: 'quarantined', is_online: true }, now), 'frozen');
assert.equal(machines.state({ is_online: true }, now), 'online');
assert.equal(machines.state({ last_heartbeat_at: fresh }, now), 'online');
assert.equal(machines.state({ last_heartbeat_at: old }, now), 'offline');
assert.equal(machines.state({ is_online: false, last_heartbeat_at: fresh }, now), 'offline');

const fleet = [{ agent_id: 'a-1', hostname: '<img onerror=x>', is_online: true }, { agent_id: 'a-gone', hostname: 'left', status: 'deregistered' }];
const viewer = machines.rows(fleet, { filter: 'all', search: '', admin: false, now });
assert.ok(!viewer.includes('a-gone'), 'a deregistered machine is not listed');
assert.ok(!viewer.includes('<button type="button" class="btn" data-action'), 'a viewer changes nothing');
assert.ok(!viewer.includes('<img'), 'a host name is text');
assert.ok(machines.rows(fleet, { filter: 'all', search: '', admin: true, now }).includes('data-action="freeze"'));

const sync = machines.sync({ workstations: [{ instance_id: 'i-1', status: 'something_new' }] }, false);
assert.ok(sync.includes('something_new'));
assert.ok(!/pill g/.test(sync), 'an unknown state is not drawn as good');

(async () => {
  const said = [], read = [];
  const elements = {};
  const shell = {
    confirm: () => true,
    post: () => Promise.reject(new Error('HTTP 500: broken')),
    getJSON: url => { read.push(url); return Promise.resolve({ agents: [] }); },
    say: text => said.push(text),
    epoch: () => 1,
    role: () => 'admin',
    $: id => (elements[id] = elements[id] || { value: '', innerHTML: '', textContent: '' }),
  };
  await machines.act(shell, 'freeze', 'a-1');
  assert.ok(said[0].includes('HTTP 500'), 'a failed action says so');
  assert.ok(read.includes('/api/v1/agents'), 'and reads the state again');
})().catch(err => { console.error(err); process.exit(1); });
