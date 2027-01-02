// Run with: node tests/test_console_setup.cjs (no packages required).
const assert = require('node:assert/strict');
const path = require('node:path');
const web = path.join(__dirname, '../bap-controlplane/internal/dashboardui/web');
const setup = require(path.join(web, 'setup.js'));

const rule = setup.limitToRule({ action: 'pay', resource: 'api:payments', field: 'amount', max: '500' });
assert.deepEqual(rule, { action: 'pay', resource: 'api:payments', fields: { amount: { type: 'number', max: 500 } } });
assert.equal(setup.ruleToSentence(rule), 'pay on api:payments: amount is at most 500.');
// A decimal keeps its own spelling, so the control plane reads what was typed.
assert.equal(setup.limitToRule({ action: 'pay', field: 'amount', max: '0.00000001' }).fields.amount.max, '0.00000001');
assert.deepEqual(setup.limitToRule({ action: 'pay', field: 'currency', allowed: 'EUR, USD', approve_each_time: true }),
  { action: 'pay', fields: { currency: { type: 'string', allowed: ['EUR', 'USD'] } }, approve_each_time: true });
assert.equal(setup.ruleToSentence({ action: 'delete', approve_each_time: true }), 'delete: a person approves each time.');

// A page with a stand-in for the part of the document the screens draw into.
function screen(view, options = {}) {
  const message = { textContent: '' };
  const listeners = {};
  const body = {
    innerHTML: '', controls: [],
    addEventListener(type, fn) { listeners[type] = fn; },
    querySelector(selector) { return selector === '[id="setupMessage"]' ? message : null; },
    querySelectorAll(selector) { return selector === 'input, select, textarea' ? this.controls : []; },
  };
  const calls = [];
  const modules = {};
  const shell = {
    $: () => body,
    register(hash, module) { modules[hash] = module; },
    getJSON: async () => view,
    apiFetch: async (url, opts) => {
      calls.push({ url, method: opts.method, body: opts.body && JSON.parse(opts.body) });
      if (options.fail) throw options.fail;
      return { json: async () => options.reply || view };
    },
    confirm: () => true,
    say() {},
  };
  setup.mount(shell);
  const press = (action, extra = {}) => {
    const button = { dataset: { action, ...extra } };
    listeners.click({ target: { closest: () => button }, preventDefault() {} });
  };
  const submit = () => listeners.submit({ preventDefault() {} });
  return { body, message, calls, modules, press, submit };
}

const settle = () => new Promise((resolve) => setImmediate(resolve));

(async () => {
  const saved = { source: 'console', version: 3, data: { rules: [{ action: '<b>pay</b>', resource: 'x' }] } };

  // A rule that holds markup shows as text.
  let page = screen(saved);
  assert.deepEqual(Object.keys(page.modules).sort(), ['setup/agents', 'setup/gateways', 'setup/limits', 'setup/mcp', 'setup/places', 'setup/tasks']);
  page.modules['setup/limits'].show();
  await settle();
  assert.ok(page.body.innerHTML.includes('&lt;b&gt;pay&lt;/b&gt;') && !page.body.innerHTML.includes('<b>'));

  // A second administrator is told to reload, and what they typed stays.
  const conflict = Object.assign(new Error('HTTP 409: someone else changed this setting; reload and try again'), { status: 409 });
  page = screen(saved, { fail: conflict });
  page.modules['setup/limits'].show();
  await settle();
  page.press('add', { list: 'rules' });
  page.body.controls = [{ name: 'action', type: 'text', value: 'refund' }, { name: 'resource', type: 'text', value: 'api:orders' }];
  const before = page.body.innerHTML;
  page.submit();
  await settle();
  assert.equal(page.message.textContent, 'Someone else changed this. Reload to see it.');
  assert.equal(page.body.innerHTML, before, 'the form is not drawn again');
  assert.equal(page.calls[0].body.expected_version, 3);
  assert.equal(page.calls[0].body.data.rules.length, 2);

  // A file still sets it: read it, or bring it in.
  page = screen({ source: 'file', path: 'C:/rules.json', version: 0, data: { rules: [] }, error: 'call rules are not valid' });
  page.modules['setup/limits'].show();
  await settle();
  assert.ok(page.body.innerHTML.includes('Bring these settings into the console'));
  assert.ok(page.body.innerHTML.includes('C:/rules.json') && page.body.innerHTML.includes('call rules are not valid'));
  assert.ok(/data-action="add"[^>]* disabled/.test(page.body.innerHTML));
  page.press('import');
  await settle();
  assert.equal(page.calls[0].url, '/api/v1/setup/call_rules/import');

  // The gateway key shows once.
  page = screen({ source: 'none', version: 0 }, { reply: { id: 'payments', key: 'k-123<' } });
  page.modules['setup/gateways'].show();
  await settle();
  page.press('add', { list: 'gateways' });
  page.body.controls = [{ name: 'id', type: 'text', value: 'payments' }, { name: 'resources', type: 'textarea', value: 'urn:a\nurn:b' }];
  page.submit();
  await settle();
  assert.equal(page.calls[0].url, '/api/v1/setup/gateways/keys');
  assert.deepEqual(page.calls[0].body, { id: 'payments', resources: ['urn:a', 'urn:b'] });
  assert.ok(page.body.innerHTML.includes('k-123&lt;') && page.body.innerHTML.includes('You cannot see this key again.'));
  assert.ok(page.body.innerHTML.includes('Copy'));

  // Trusted places: said when empty, then saved one folder on each line.
  page = screen({ places: [] }, { reply: { places: ['C:\\Program Files\\<tools>', '/opt/tools'] } });
  page.modules['setup/places'].show();
  await settle();
  assert.ok(page.body.innerHTML.includes('No places set. Every program has a local identity.'));
  page.press('edit');
  page.body.controls = [{ name: 'places', type: 'textarea', value: 'C:\\Program Files\\<tools>\r\n\n /opt/tools ' }];
  page.submit();
  await settle();
  assert.deepEqual(page.calls[0], { url: '/api/v1/admin/trusted-places', method: 'POST', body: { places: ['C:\\Program Files\\<tools>', '/opt/tools'] } });
  assert.ok(page.body.innerHTML.includes('&lt;tools&gt;') && !page.body.innerHTML.includes('<tools>'));
})().catch((err) => { console.error(err); process.exit(1); });
