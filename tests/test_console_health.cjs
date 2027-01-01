// Run with: node tests/test_console_health.cjs (no packages required).
const assert = require('node:assert/strict');
const path = require('node:path');
const { health } = require(path.join(__dirname, '../bap-controlplane/internal/dashboardui/web/health.js'));

const check = state => ({ version: '<v>', events: 2, checks: [{ id: 'x', name: '<b>', state, detail: '<i>' }] });

const html = health(check('<s>'), false);
for (const raw of ['<v>', '<b>', '<i>', '<s>']) assert.ok(!html.includes(raw), raw);
assert.ok(html.includes('Not reported'), 'an unknown state is not reported');
assert.ok(health(check('constructor'), false).includes('Not reported'));

for (const [state, word] of [['ok', 'OK'], ['warning', 'Warning'], ['failing', 'Failing'],
  ['not_reported', 'Not reported'], ['not_connected', 'Not connected'], ['unconfirmed', 'Not confirmed']]) {
  assert.ok(health(check(state), false).includes('<td>' + word + '</td>'), word);
}
assert.ok(health({}, false).includes('not reported'));
assert.ok(!html.includes('Download'), 'a viewer cannot download');
const admin = health(check('ok'), true);
for (const words of ['Download audit log', 'Download as CEF', 'bap-verify-audit &lt;file&gt;']) assert.ok(admin.includes(words), words);
