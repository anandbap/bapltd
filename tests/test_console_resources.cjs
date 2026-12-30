// Run with: node tests/test_console_resources.cjs (no packages required).
const assert = require('node:assert/strict');
const path = require('node:path');
const resources = require(path.join(__dirname, '../bap-controlplane/internal/dashboardui/web/resources.js'));

const gateway = {
  gateway: '<img>', stale: false, reported_at: '2026-12-30T10:00:00Z', github: true,
  apis: [{ name: '<b>', origin: '"o"', credential_env: 'ORDERS_API_TOKEN', credential_header: 'Authorization',
    actions: { 'orders.read': ['GET /orders/<x>'] }, recent_calls: 3 }],
  buckets: [{ name: 'reports', region: 'eu-west-1', role_arn: '<arn>' }],
};
const data = { gateways: [gateway], databases: [{ resource: '<db>', certificates: 2, instances: 1, last_issued: '2026-12-30T10:00:00Z' }], database_ca: true };

for (const html of [resources.apis(data), resources.databases(data), resources.credentials(data)]) {
  for (const raw of ['<img>', '<b>', '<x>', '<arn>', '<db>']) assert.ok(!html.includes(raw), raw);
}
assert.ok(resources.credentials(data).includes('ORDERS_API_TOKEN'));
assert.ok(!resources.apis(data).includes('not reported since'));
assert.ok(resources.apis({ gateways: [{ ...gateway, stale: true }] }).includes('not reported since'));
assert.ok(resources.credentials({ gateways: [{ ...gateway, stale: true }] }).includes('not reported since'));
assert.ok(resources.apis({ gateways: [] }).includes('No gateway has reported.'));
assert.ok(resources.apis({}).includes('not reported'));
assert.ok(resources.databases({}).includes('not reported'));
assert.ok(resources.databases({ databases: [], database_ca: false }).includes('off on this control plane'));

const mcp = resources.mcp({ total: 2, findings: [{ name: '<s>', instance_id: 'w1', client: 'vscode' }] });
assert.ok(!mcp.includes('<s>'));
assert.ok(mcp.includes('not a list of every MCP server'));
assert.ok(mcp.includes('Showing 1 of 2.'));
assert.ok(resources.mcp({}).includes('not reported'));
