// Run with: node tests/test_console_add_api.cjs (no packages required).
const assert = require('node:assert/strict');
const path = require('node:path');
const add = require(path.join(__dirname, '../bap-controlplane/internal/dashboardui/web/add-api.js'));

assert.equal(add.resourceFor('POST /orders/*/refund'), '/orders/*');
assert.equal(add.resourceFor('GET /orders'), '/orders');
assert.deepEqual(add.typedActions('orders.read = GET /orders\norders.read = GET /orders/*\n\norders.refund = POST /orders/*/refund'),
  { 'orders.read': ['GET /orders', 'GET /orders/*'], 'orders.refund': ['POST /orders/*/refund'] });
assert.throws(() => add.typedActions('orders GET /orders'), /action = METHOD/);

// Access: one grant rule for each agent and resource, and a limit becomes a call rule.
const access = add.accessRules({ 'orders.refund': ['POST /orders/*/refund'] },
  { 'orders.refund': { who: 'support, billing', field: 'amount', max: '100', ask: true } });
assert.deepEqual(access.grants, [
  { agent_type: 'support', action: 'orders.refund', resource: '/orders/*', months: 12 },
  { agent_type: 'billing', action: 'orders.refund', resource: '/orders/*', months: 12 },
]);
assert.deepEqual(access.calls, [{ action: 'orders.refund', fields: { amount: { type: 'number', max: 100 } }, approve_each_time: true }]);
assert.deepEqual(access.fields, { 'orders.refund': ['amount'] });

// Ready only when the gateway itself says it holds the secret.
const report = (present, problem) => ({ gateways: [{ gateway: 'g1', api_status: [{ name: 'orders', credential_present: present, problem }] }] });
assert.equal(add.gatewayState(report(true), 'g1', 'orders').ready, true);
assert.equal(add.gatewayState(report(false), 'g1', 'orders').ready, false);
assert.equal(add.gatewayState(report(true), 'g2', 'orders').ready, false);
assert.equal(add.gatewayState(report(true, 'bad <b>'), 'g1', 'orders').problem, 'bad <b>');

const settle = async () => { for (let i = 0; i < 10; i++) await new Promise((resolve) => setImmediate(resolve)); };

(async () => {
  const listeners = {};
  const box = {
    innerHTML: '', controls: [],
    addEventListener(type, fn) { listeners[type] = fn; },
    querySelectorAll(selector) { return selector === 'input, select, textarea' ? this.controls : []; },
  };
  const sent = [];
  const modules = {};
  const answers = {
    '/api/v1/setup/apis': { source: 'console', version: 2, data: { apis: [] } },
    '/api/v1/setup/call_rules': { source: 'none', version: 0, data: null },
    '/api/v1/setup/mcp': { source: 'none', version: 0, data: null },
    '/api/v1/admin/policy/settings': { grant_rules: { enforce: true, rules: [] } },
    '/api/v1/resources': report(true),
  };
  const shell = {
    $: () => box,
    register(hash, module) { modules[hash] = module; },
    getJSON: async (url) => answers[url],
    post: async (url, body) => {
      sent.push({ method: 'POST', url, body });
      if (url.endsWith('/preview')) {
        return { api: { gateway: 'g1', name: 'orders', url: 'https://orders.internal', secret_name: 'ORDERS_TOKEN', actions: { 'orders.read': ['GET /orders'] } },
          skipped: ['GET /files/{name}.json: <img> a parameter must be a whole path segment'] };
      }
      if (url.endsWith('/check')) return { decision: 'allow', reasons: ['The rules allow this call.'] };
      return {};
    },
    apiFetch: async (url, opts) => {
      sent.push({ method: opts.method, url, body: JSON.parse(opts.body) });
      return { json: async () => ({}) };
    },
    say() {}, epoch: () => 1,
  };
  add.mount(shell);
  modules['setup/add-api'].show();
  await settle();

  const type = (values) => { box.controls = Object.entries(values).map(([name, value]) => ({ name, value, type: 'text' })); };
  const next = async (action) => {
    listeners.submit({ preventDefault() {} });
    await settle();
  };

  type({ kind: 'api', name: 'orders', url: 'https://orders.internal', gateway: 'g1', secret_name: 'ORDERS_TOKEN' });
  await next();
  type({ openapi: '{"openapi":"3.0.0"}', actions: '' });
  await next();
  assert.ok(box.innerHTML.includes('&lt;img&gt;') && !box.innerHTML.includes('<img>'), 'a skipped operation shows as text');
  assert.ok(box.innerHTML.includes('orders.read'));

  type({ who0: 'support', field0: '', max0: '' });
  await next();
  const saved = sent.filter((s) => s.method === 'PUT' || s.url.endsWith('/policy/settings'));
  assert.deepEqual(saved.map((s) => s.url), ['/api/v1/setup/apis', '/api/v1/admin/policy/settings']);
  assert.equal(saved[0].body.expected_version, 2);
  assert.equal(saved[0].body.data.apis[0].name, 'orders');
  assert.ok(box.innerHTML.includes('bapgateway secret set ORDERS_TOKEN'));

  await next(); // the gateway reports the secret
  assert.ok(box.innerHTML.includes('Ready') && box.innerHTML.includes('Check a call'));
  assert.ok(box.innerHTML.includes('This checks the rules. It does not call the API.'));

  console.log('test_console_add_api: ok');
})().catch((err) => { console.error(err); process.exit(1); });
