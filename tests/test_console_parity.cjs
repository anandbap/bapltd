// Run with: node tests/test_console_parity.cjs (no packages required).
// Every API the old screens' scripts use is used by the console, or is named here with the reason it is not.
// The last four entries are what the old dashboard could do that the console does not.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const internal = path.join(__dirname, '../bap-controlplane/internal');
const read = file => fs.readFileSync(path.join(internal, file), 'utf8');
const apis = text => [...text.matchAll(/\/api\/[A-Za-z0-9_./-]+/g)].map(m => m[0].replace(/\.$/, ''));

const DROPPED = {
  '/api/v1/financial-records': 'placeholder text, not a call',
  '/api/v1/control/chain/verify': 'replaced by GET /api/v1/home and /api/v1/assurance, which report the log chain',
  '/api/activity/summary': 'the stat cards are dropped; Home counts replace them',
  '/api/v1/sessions/transcript': 'the conversation view is replaced by session history and Reveal',
};

const page = read('dashboardui/web/v4.html');
const loaded = [...page.matchAll(/<script src="([^"]+)"/g)].map(m => m[1].startsWith('/agents/')
  ? 'api/agents_ui/' + m[1].slice('/agents/'.length) : 'dashboardui/web/' + m[1].slice('/dashboard/'.length));
const used = new Set(loaded.flatMap(file => apis(read(file))));

const old = ['dashboardui/web/admin.js', 'dashboardui/web/layers.js',
  'dashboardui/web/discovery.js', 'api/agents_ui/app.js'].flatMap(file => apis(read(file)));
assert.deepEqual([...new Set(old)].filter(api => !used.has(api) && !DROPPED[api]).sort(), []);
