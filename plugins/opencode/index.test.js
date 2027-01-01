const test = require('node:test');
const assert = require('node:assert/strict');
const child = require('node:child_process');

for (const entry of ['./index.js', '../../bap/plugins/opencode/index.js']) {
  async function before(t, result) {
    t.mock.method(child, 'spawnSync', (_, args) =>
      args.includes('SessionStart') ? { status: 0, stdout: '{"allowed":true}' } : result);
    delete require.cache[require.resolve(entry)];
    const plugin = await require(entry)({});
    return plugin['tool.execute.before']({ tool: 'shell', args: { command: 'example' } }, {});
  }

  test('TestOpenCodeRegistersHooksByName ' + entry, async t => {
    t.mock.method(child, 'spawnSync', () => ({ status: 0, stdout: '{"allowed":true}' }));
    delete require.cache[require.resolve(entry)];
    const plugin = await require(entry)({});
    assert.equal(typeof plugin['tool.execute.before'], 'function');
    assert.equal(typeof plugin['tool.execute.after'], 'function');
    assert.equal(plugin.tool, undefined);
  });

  test('TestOpenCodeShellAdapterRefusesWithoutBroker ' + entry, () => {
    const dir = require('node:path').dirname(require.resolve(entry));
    const script = require('node:fs').readFileSync(require('node:path').join(dir, 'scripts', 'bap-hook-adapter'), 'utf8');
    assert.doesNotMatch(script, /"allowed":\s*true/);
  });

  test('TestOpenCodeRefusesWhenAdapterFails ' + entry, async t => {
    for (const result of [
      { error: new Error('ENOENT'), status: null },
      { status: 1, stdout: '{"allowed":true}' },
      { status: 0, stdout: '' },
      { status: 0, stdout: '{' },
      { status: 0, stdout: '{}' },
    ]) {
      await t.test(JSON.stringify(result), async sub => {
        await assert.rejects(before(sub, result), /BAP POLICY ENFORCEMENT/);
      });
    }
  });

  test('TestOpenCodeRefusesWhenServiceDown ' + entry, async t => {
    await assert.rejects(before(t, {
      status: 1, stderr: 'connection refused', stdout: '{"error":"service unavailable"}'
    }), /BAP POLICY ENFORCEMENT/);
  });
}
