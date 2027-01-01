// Run with: node tests/test_console_policy.cjs (no packages required).
const assert = require('node:assert/strict');
const path = require('node:path');
const policy = require(path.join(__dirname, '../bap-controlplane/internal/dashboardui/web/policy.js'));

assert.deepEqual(policy.diff('a\nb\nc', 'a\nc\nd'), [
  { t: ' ', line: 'a' }, { t: '-', line: 'b' }, { t: ' ', line: 'c' }, { t: '+', line: 'd' },
]);

const data = {
  current_version: 5, kill_switch: false, current_digest: 'new',
  versions: [
    { version: 4, digest: 'new', policy_cedar: 'forbid(principal, action, resource);', by: 'pat@example.test', reason: '<img src=x>', at: '2027-01-01T10:00:00Z' },
    { version: 1, digest: 'old', policy_cedar: 'permit(principal, action, resource);', by: '', reason: '', at: '2027-01-01T09:00:00Z' },
  ],
};
const admin = policy.history(data, true);
assert.ok(admin.includes('&lt;img src=x&gt;') && !admin.includes('<img'), 'a reason with markup shows as text');
assert.ok(admin.includes('pat@example.test') && admin.includes('Set when the server started'));
assert.ok(admin.includes('- permit(principal, action, resource);') && admin.includes('+ forbid(principal, action, resource);'));
assert.ok(admin.includes('data-restore="1"') && !admin.includes('data-restore="4"'), 'the policy in use has no Restore');
assert.ok(!policy.history(data, false).includes('data-restore'), 'a viewer only reads');
assert.ok(policy.history({ versions: [] }, true).includes('No published policy'));

const settle = () => new Promise((resolve) => setImmediate(resolve));

(async () => {
  const listeners = {};
  const reason = { value: '' };
  const preview = { innerHTML: '' };
  const box = {
    innerHTML: '',
    addEventListener(type, fn) { listeners[type] = fn; },
  };
  const posts = [];
  const modules = {};
  let conflict = false;
  const shell = {
    $: (id) => ({ policyHistory: box, restoreReason: reason, restorePreview: preview })[id],
    register(hash, module) { modules[hash] = module; },
    getJSON: async () => data,
    post: async (url, body) => {
      posts.push({ url, body });
      if (url.endsWith('/simulate')) return { draft_policy_valid: true, replay: { commands_replayed: 12, newly_denied: 0, newly_allowed: 3, rows: [] } };
      if (conflict) throw new Error('HTTP 409: the policy changed since it was loaded; reload and try again');
      return { version: 6 };
    },
    role: () => 'admin', epoch: () => 1, say() {},
  };
  policy.mount(shell);
  modules['policies/cedar'].show();
  await settle();
  const press = (dataset) => listeners.click({ target: { closest: () => ({ dataset, disabled: false }) } });

  // Restore shows the test first and changes nothing.
  press({ restore: '1' });
  await settle();
  assert.deepEqual(posts.map((p) => p.url), ['/api/v1/policies/cedar/simulate']);
  assert.equal(posts[0].body.draft_policy, 'permit(principal, action, resource);');
  assert.ok(preview.innerHTML.includes('12') && preview.innerHTML.includes('3') && preview.innerHTML.includes('data-confirm="1"'));

  // No reason, no restore.
  press({ confirm: '1' });
  await settle();
  assert.equal(posts.length, 1);

  reason.value = 'too strict';
  press({ confirm: '1' });
  await settle();
  assert.deepEqual(posts[1], { url: '/api/v1/policy/restore', body: { version: 1, expected_version: 5, reason: 'too strict' } });

  // A second administrator is told to reload.
  conflict = true;
  press({ restore: '1' });
  await settle();
  reason.value = 'again';
  press({ confirm: '1' });
  await settle();
  assert.ok(preview.innerHTML.includes('reload'));

  console.log('test_console_policy: ok');
})().catch((err) => { console.error(err); process.exit(1); });
