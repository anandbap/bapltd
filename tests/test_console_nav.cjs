// Run with: node tests/test_console_nav.cjs (no packages required).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const web = path.join(__dirname, '../bap-controlplane/internal/dashboardui/web');
const nav = require(path.join(web, 'nav.js'));

for (const [role, want] of [['realm-admin', 'admin'], ['realm-viewer', 'viewer'], ['enclave-admin', 'enclave'], ['enclave-viewer', 'enclave']]) {
  assert.equal(nav.role({ role }), want, role);
}
assert.equal(nav.role(null), '');
assert.equal(nav.role({ role: 'something-new' }), '');

const viewer = ['home', 'freeze', 'inbox', 'assurance', 'activity', 'activity/sessions', 'activity/review', 'agents/machines',
  'resources/apis', 'resources/databases', 'resources/credentials', 'access/grants', 'access/delegation', 'policies/layers', 'settings/health'];
const admin = ['home', 'freeze', 'inbox', 'setup/add-api', 'setup/limits', 'setup/tasks', 'setup/gateways', 'setup/mcp', 'setup/agents', 'setup/places',
  'assurance', 'activity', 'activity/sessions', 'activity/review', 'activity/events',
  'agents/programs', 'agents/instances', 'agents/machines', 'agents/discovery',
  'resources/apis', 'resources/databases', 'resources/mcp', 'resources/credentials',
  'access/grants', 'access/delegation', 'access', 'access/approvals', 'access/tokens',
  'policies/roles', 'policies/rules', 'policies/cedar', 'policies/layers',
  'settings/health', 'settings/enrollment', 'settings/passkeys', 'settings/network', 'settings/platform'];
assert.deepEqual(nav.pages('admin').map(p => p.hash), admin);
assert.deepEqual(nav.pages('viewer').map(p => p.hash), viewer);
assert.deepEqual(nav.pages('enclave').map(p => p.hash), ['policies/layers']);
assert.deepEqual(nav.pages(''), []);
assert.equal(nav.resolve('#access', 'viewer'), 'home');
assert.equal(nav.resolve('#nonsense', 'admin'), 'home');
assert.equal(nav.resolve('', 'enclave'), 'policies/layers');
assert.equal(nav.resolve('#activity', ''), '');
assert.equal(nav.resolve('#agents', 'admin'), 'agents/programs', 'the old /agents address');
assert.equal(nav.resolve('#inbox/call/wa-1', 'viewer'), 'inbox', 'a link to one item');

// ---- the shell, run against a fake page ----
function element() {
  return {
    hidden: false, textContent: '', innerHTML: '', value: '', open: false, dataset: {}, listeners: {},
    addEventListener(type, fn) { this.listeners[type] = fn; },
    getAttribute() { return ''; }, hasAttribute() { return false; }, focus() {}, close() { this.open = false; }, showModal() { this.open = true; },
  };
}
const tick = () => new Promise(resolve => setImmediate(resolve));
const settle = async () => { for (let i = 0; i < 20; i++) await tick(); };
const answer = (status, body) => Promise.resolve({
  ok: status >= 200 && status < 300, status,
  json: () => Promise.resolve(body), text: () => Promise.resolve(JSON.stringify(body)),
});

async function shellTest() {
  const elements = new Map(), windowListeners = {};
  const $ = id => { if (!elements.has(id)) elements.set(id, element()); return elements.get(id); };
  let signedIn = true, holdCalls = null;
  const context = {
    console, setTimeout, clearTimeout, URLSearchParams,
    FormData: class { forEach() {} },
    location: { search: '', pathname: '/dashboard/v4/', hash: '#activity' },
    history: { replaceState() {} },
    sessionStorage: { getItem: () => 'token-1', setItem() {}, removeItem() {} },
    document: { getElementById: $, querySelectorAll: () => [], createElement: element, title: '' },
    fetch(url) {
      if (url === '/dashboard-config') return answer(200, {});
      if (!signedIn) return answer(401, { error: 'no' });
      if (url === '/api/v1/admin/inspector/data') return answer(200, {});
      if (url.startsWith('/api/v1/calls') && holdCalls) return new Promise(resolve => { holdCalls = resolve; });
      if (url.startsWith('/api/v1/calls')) return answer(200, { calls: [{ id: 'g-1' }] });
      return answer(200, { requirements: [] });
    },
    BapNav: nav,
    BapCalls: { row: () => '<row>', panel: () => '<panel>' },
    BapAssurance: { page: () => '<assurance>' },
  };
  context.window = context;
  context.addEventListener = (type, fn) => { windowListeners[type] = fn; };
  vm.createContext(context);
  vm.runInContext(fs.readFileSync(path.join(web, 'v4.js'), 'utf8'), context);
  const shell = context.BapShell;

  let resets = 0;
  const module = { show() {}, hide() {}, reset() { resets++; } };
  shell.register('activity', module);
  shell.register('assurance', module);
  await shell.start();
  await settle();
  assert.equal(shell.role(), 'admin');
  assert.equal($('list').innerHTML, '<row>');

  // Signing in reset the module once; only what follows is counted.
  resets = 0;
  const before = shell.epoch();
  context.location.hash = '#assurance';
  windowListeners.hashchange();
  assert.notEqual(shell.epoch(), before, 'every navigation moves the epoch');

  // An answer for a page already left does not paint it.
  context.location.hash = '#activity';
  holdCalls = true;
  $('list').innerHTML = '';
  windowListeners.hashchange();
  await settle();
  const late = holdCalls;
  holdCalls = null;
  context.location.hash = '#assurance';
  windowListeners.hashchange();
  late(await answer(200, { calls: [{ id: 'g-2' }] }));
  await settle();
  assert.equal($('list').innerHTML, '', 'a late answer is dropped');

  // A refused read while signed in empties every page.
  $('list').innerHTML = '<row>';
  $('panel').innerHTML = '<panel>';
  signedIn = false;
  await assert.rejects(shell.getJSON('/api/v1/calls'));
  await settle();
  assert.equal(shell.role(), '');
  assert.equal(resets, 1);
  assert.equal($('list').innerHTML, '');
  assert.equal($('panel').innerHTML, '');
}

shellTest().catch(err => { console.error(err); process.exit(1); });
