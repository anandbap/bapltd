// Run with: node tests/test_console_hosted.cjs (no packages required).
// The shared scripts find their elements by id, so v4 has to hold each one exactly once.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const internal = path.join(__dirname, '../bap-controlplane/internal');
const read = file => fs.readFileSync(path.join(internal, file), 'utf8');
const page = read('dashboardui/web/v4.html');

const ids = [...page.matchAll(/\sid="([^"]+)"/g)].map(m => m[1]);
const twice = ids.filter((id, i) => ids.indexOf(id) !== i);
assert.deepEqual(twice, [], 'no duplicate id');

const used = new Set();
for (const file of ['dashboardui/web/admin.js', 'dashboardui/web/layers.js', 'dashboardui/web/discovery.js', 'api/agents_ui/app.js']) {
  // In app.js el() makes an element; in discovery.js it looks one up.
  const lookup = file.endsWith('app.js') ? /\$\(\s*"([A-Za-z][A-Za-z0-9_-]*)"\s*\)/g
    : /(?:\$|\bel|showMessage|\bstatus|\btext)\(\s*'([A-Za-z][A-Za-z0-9_-]*)'\s*[),]/g;
  for (const m of read(file).matchAll(lookup)) used.add(m[1]);
}
// The sign-in page of app.js stays at /agents.
for (const id of ['app', 'login', 'loginerror', 'token', 'signout', 'who', 'nav']) used.delete(id);
assert.deepEqual([...used].filter(id => !ids.includes(id)).sort(), [], 'every id the shared scripts look up');
