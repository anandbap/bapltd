// Run with: node tests/test_console_registry.cjs (no packages required).
// /agents/app.js, both on its own page and hosted by the v4 console.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const source = fs.readFileSync(path.join(__dirname, '../bap-controlplane/internal/api/agents_ui/app.js'), 'utf8');

function element() {
  return {
    hidden: false, textContent: '', value: '', checked: false, dataset: {}, style: {}, children: [], draws: 0,
    append(...c) { this.children.push(...c); }, replaceChildren(...c) { this.children = c; this.draws++; },
    add() {}, setAttribute() {}, addEventListener() {}, querySelectorAll: () => [], closest: () => null, reset() {},
  };
}
const tick = () => new Promise(resolve => setImmediate(resolve));
const settle = async () => { for (let i = 0; i < 30; i++) await tick(); };
const respond = (status, body) => ({ ok: status < 300, status, json: () => Promise.resolve(body) });
const overview = { agents: [], requests: [], roles: [], rules: [], workstations: [], enforce: false, agents_total: 0 };

function load(host) {
  const elements = new Map(), requests = [], timers = [];
  const $ = id => { if (!elements.has(id)) elements.set(id, element()); return elements.get(id); };
  const page = { $, requests, timers, status: 200, hold: null };
  const context = {
    console, URLSearchParams,
    location: { hash: '', search: '', origin: 'http://localhost' },
    sessionStorage: { getItem: () => '', setItem() {}, removeItem() {} },
    document: { getElementById: $, createElement: element, createTextNode: element, querySelectorAll: () => [], activeElement: null },
    setInterval: fn => { timers.push(fn); return timers.length; },
    clearInterval: () => { timers.length = 0; },
    confirm: () => true,
    Option: function () {},
    fetch(url, options) {
      requests.push({ url, headers: options.headers });
      const body = url.includes('access-requests') ? { requests: [] } : url.includes('passkeys') ? { passkeys: [] } : overview;
      const reply = respond(page.status, body);
      if (page.hold) return new Promise(resolve => page.hold.push(() => resolve(reply)));
      return Promise.resolve(reply);
    },
  };
  context.window = context;
  context.addEventListener = () => {};
  if (host) context.BapHost = host;
  vm.createContext(context);
  vm.runInContext(source, context);
  page.context = context;
  return page;
}

(async () => {
  let signedOut = 0;
  const host = { token: () => 'host-token', page: () => 'programs', signedOut: () => { signedOut++; } };

  const page = load(host);
  await settle();
  assert.equal(page.requests.length, 0, 'hosted, it does not start by itself');
  assert.equal(page.timers.length, 0);
  const registry = page.context.BapRegistry;

  registry.show();
  await settle();
  assert.equal(page.requests[0].url, '/api/v1/admin/agents/overview');
  assert.equal(page.requests[0].headers['X-BAP-Admin-Token'], 'host-token');

  page.$('enrollresult').children = ['code'];
  page.$('tbody').children = ['row'];
  registry.reset();
  assert.deepEqual(page.$('enrollresult').children, []);
  assert.deepEqual(page.$('tbody').children, []);
  assert.equal(page.timers.length, 0, 'reset stops the refresh');

  // An answer that arrives after hide() draws nothing.
  page.hold = [];
  registry.show();
  await settle();
  registry.hide();
  const draws = page.$('tbody').draws;
  while (page.hold.length) { page.hold.shift()(); await settle(); }
  assert.equal(page.$('tbody').draws, draws);
  page.hold = null;

  page.status = 403;
  registry.show();
  await settle();
  assert.equal(signedOut, 1);
  assert.deepEqual(page.$('tbody').children, []);
  assert.equal(page.timers.length, 0);

  const alone = load(null);
  await settle();
  assert.equal(alone.requests[0].url, '/api/v1/admin/agents/overview', 'on its own page it asks as before');
  assert.equal(alone.context.BapRegistry, undefined);
})().catch(err => { console.error(err); process.exit(1); });
