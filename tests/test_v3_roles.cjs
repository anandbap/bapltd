// Run with: node tests/test_v3_roles.cjs (no packages required).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const html = fs.readFileSync(path.join(__dirname, '../bap-controlplane/internal/dashboardui/web/v3.html'), 'utf8').replace(/\r\n/g, '\n');
const start = html.indexOf('  function applyRole()');
assert.ok(start > 0, 'v3.html has no applyRole');

const elements = new Map();
const $ = id => {
  if (!elements.has(id)) {
    assert.match(html, new RegExp('id="' + id + '"'), id + ' must exist in v3.html');
    elements.set(id, { hidden: false });
  }
  return elements.get(id);
};
let switched = [];
const S = { mode: 'live', roleKnown: true };
const ctx = vm.createContext({ $, S, switchView: target => { switched.push(target); $('viewAdmin').hidden = true; $('viewOBO').hidden = true; $('viewActivity').hidden = false; } });
vm.runInContext(html.slice(start, html.indexOf('  function updateAdminUI(', start)), ctx);
const views = ['viewActivity', 'viewWorkstations', 'viewDiscovery', 'viewOBO', 'viewAdmin', 'viewEvents'];
const all = ['navActivity', 'navWorkstations', 'navDiscovery', 'navOBO', 'navAdmin', 'navEvents', 'agentsLink', 'policiesLink'];
function shown(role, mode) {
  S.adminActive = role === 'admin';
  S.viewer = role === 'viewer';
  S.mode = mode || 'live';
  views.forEach(v => { $(v).hidden = v !== 'viewActivity'; });
  ctx.applyRole();
  return all.filter(id => !$(id).hidden);
}

assert.deepEqual(shown(''), []);
assert.equal($('signInGate').hidden, false);
assert.equal($('mainViews').hidden, true);

assert.deepEqual(shown('viewer'), ['navActivity', 'navWorkstations', 'navDiscovery', 'navEvents']);
assert.equal($('signInGate').hidden, true);
assert.equal($('mainViews').hidden, false);

assert.deepEqual(shown('admin'), all);
assert.deepEqual(shown('', 'demo'), ['navActivity'], 'the demo is simulated data and needs no sign-in');
assert.equal($('mainViews').hidden, false);

// An open admin view is left when the role no longer allows it.
S.adminActive = false; S.viewer = true; S.mode = 'live'; switched = [];
$('viewActivity').hidden = true; $('viewAdmin').hidden = false;
ctx.applyRole();
assert.deepEqual(switched, ['activity']);
console.log('PASS v3 shows each role only its pages');
