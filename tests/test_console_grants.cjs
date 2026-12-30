// Run with: node tests/test_console_grants.cjs (no packages required).
const assert = require('node:assert/strict');
const path = require('node:path');
const grants = require(path.join(__dirname, '../bap-controlplane/internal/dashboardui/web/grants.js'));

const grant = more => ({ grant_id: 'g1', instance_id: 'a', action: 'orders.read', resource: '/orders/1', max_uses: 1, uses: 0, state: 'live', ...more });
const one = (more, admin) => grants.grants({ grants: [grant(more)] }, admin);

for (const [more, words] of [
  [{}, 'Live, not used'],
  [{ state: 'used', uses: 1 }, 'Used 1 of 1'],
  [{ state: 'expired_unused' }, 'Expired, never used'],
  [{ state: 'revoked', revoked_by: 'pat' }, 'Revoked by pat'],
  [{ state: 'expiry_unknown' }, 'Expiry unknown'],
]) assert.ok(one(more, false).includes(words), words);

assert.ok(one({}, true).includes('Revoke this grant'));
assert.ok(one({}, true).includes('Revoke this agent and its children'));
assert.ok(!one({}, false).includes('<button'), 'a viewer has no buttons');
assert.ok(!one({ state: 'used', uses: 1 }, true).includes('<button'), 'only a live grant is revoked');
assert.ok(!one({ action: '<b>', resource: '<i>', agent: '<u>' }, false).match(/<(b|i|u)>/));

const chain = grants.delegation({ grants: [
  grant({ grant_id: 'g3', instance_id: 'c', lineage: ['a', 'b', 'c'] }),
  grant({ grant_id: 'g2', instance_id: 'b', lineage: ['a', 'b'] }),
  grant({ grant_id: 'g1', instance_id: 'a', lineage: ['a'] }),
] }, false);
assert.equal((chain.match(/<li>/g) || []).length, 3);
assert.ok(chain.indexOf('<code>a</code>') < chain.indexOf('<code>b</code>') && chain.indexOf('<code>b</code>') < chain.indexOf('<code>c</code>'));
assert.ok(grants.delegation({ grants: [grant({ lineage: ['a'] })] }, false).includes('No delegated grant'));
assert.ok(grants.grants({ grants: [], truncated: true }, false).includes('Older events are left out'));
assert.ok(grants.grants({}, false).includes('not reported'));
