// Run with: node tests/test_console_tokens.cjs (no packages required).
const assert = require('node:assert/strict');
const path = require('node:path');
const tokens = require(path.join(__dirname, '../bap-controlplane/internal/dashboardui/web/tokens.js'));

const now = Date.parse('2026-12-30T12:00:00Z');
const html = tokens.page({
  active_tokens: [{ token_id: 't-1', status: 'active', expires_at: '2026-12-30T11:00:00Z', scopes: ['<img onerror=x>'], access_token: 'RAW-SECRET' }],
  exchanges: [{ exchange_id: 'e-1', status: 'DENIED', decision_reason: 'token replay detected', subject_token: 'RAW-SECRET' }],
  zsp_grants: [{ grant_id: 'g-1', max_uses: 25, uses_consumed: 3, token: 'RAW-SECRET' }],
}, now);
assert.ok(html.includes('<b>0</b> active tokens'), 'an expired token is not active');
assert.ok(html.includes('<b>1</b> replays refused'));
assert.ok(html.includes('3/25 used'), 'a bounded grant is not called single-use');
assert.ok(!html.includes('<img'));
assert.ok(!html.includes('RAW-SECRET'), 'only named fields are drawn');

const empty = tokens.page({}, now);
assert.ok(empty.includes('not reported') && !empty.includes('<b>0</b>'), 'a missing list is not zero');
