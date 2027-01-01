// Run with: node tests/test_console_inbox.cjs (no packages required).
const assert = require('node:assert/strict');
const path = require('node:path');
const inbox = require(path.join(__dirname, '../bap-controlplane/internal/dashboardui/web/inbox.js'));

const data = {
  teams: 'Not set', warning: '',
  items: [
    { kind: 'call', id: 'a b', title: '<img src=x>', who: 'dev', detail: 'amount=50', created_at: 't', decide_at: '#inbox/call/a b', can_decide: true },
    { kind: 'workstation', id: 'w1', title: 'git push', who: 'dev', detail: "Waiting for this person's passkey.", created_at: 't', decide_at: '#inbox/workstation/w1', can_decide: false },
    { kind: 'access', id: 'x', title: 'GET on /orders', who: 'i', detail: 'look', created_at: 't', decide_at: '#access', can_decide: false },
  ],
};
const html = inbox.list(data, '#inbox/workstation/w1');
assert.ok(html.includes('&lt;img src=x&gt;') && !html.includes('<img'), 'text from an agent shows as text');
assert.equal((html.match(/data-approve=/g) || []).length, 1, 'only a call that may be decided has buttons');
assert.ok(html.includes('data-approve="a b"') && html.includes('data-deny="a b"'));
assert.ok(!html.includes('href="#access"'), 'no link to decide for someone who may not');
assert.ok(/class="card selected"[^>]*>(?:(?!<\/article>).)*git push/s.test(html), 'the linked item is marked');
assert.ok(html.includes('Teams messages: Not set'));
assert.ok(inbox.list({ items: [], warning: 'Not complete.', teams: 'Set' }, '').includes('Not complete.'));
assert.ok(inbox.list({ items: [] }, '').includes('Nothing is waiting'));

const settle = () => new Promise((resolve) => setImmediate(resolve));

function page(options) {
  const listeners = {};
  const box = { innerHTML: '', hidden: true, addEventListener(type, fn) { listeners[type] = fn; } };
  const posts = [], saved = {}, modules = {};
  const shell = {
    $: () => box,
    register(hash, module) { modules[hash] = module; },
    getJSON: async () => data,
    post: async (url, body) => {
      posts.push({ url, body });
      if (options.fail) throw Object.assign(new Error('HTTP 401: sign in'), { status: 401 });
      return {};
    },
    epoch: () => 1, say() {},
  };
  inbox.mount(shell);
  const press = (dataset) => listeners.click({ target: { closest: () => ({ dataset, disabled: false }) } });
  return { box, posts, saved, modules, press };
}

(async () => {
  let p = page({});
  p.modules.inbox.show();
  await settle();
  p.press({ deny: 'a b' });
  await settle();
  assert.deepEqual(p.posts, [{ url: '/api/v1/write-approvals/a%20b/decide', body: { approve: false } }]);

  // An approval needs the approver's own sign-in.
  p = page({ fail: true });
  p.modules.inbox.show();
  await settle();
  p.press({ approve: 'a b' });
  await settle();
  assert.ok(p.box.innerHTML.includes('href="/api/v1/write-approvals/auth/start"'));

  // A person who may only approve still gets the waiting calls.
  p = page({});
  await inbox.approverOnly(async () => ({ ok: true, json: async () => ({ requests: [
    { id: 'r1', status: 'pending', operation: { action: 'refund', resource: '/orders/1', user_email: 'dev' } },
    { id: 'r2', status: 'approved', operation: { action: 'refund', resource: '/orders/2' } },
  ] }) }));
  assert.equal(p.box.hidden, false);
  assert.ok(p.box.innerHTML.includes('data-approve="r1"') && !p.box.innerHTML.includes('r2'));
  await inbox.approverOnly(async () => ({ ok: false, status: 401 }));
  assert.ok(p.box.innerHTML.includes('href="/api/v1/write-approvals/auth/start"'));

  console.log('test_console_inbox: ok');
})().catch((err) => { console.error(err); process.exit(1); });
