// Run with node tests/test_v3_permissions.cjs; no external packages required.
// Covers the "What needs approval" switches in the v3 admin view.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const flush = () => new Promise(resolve => setImmediate(resolve));
const web = path.join(__dirname, '../bap-controlplane/internal/dashboardui/web');

async function main() {
  const html = fs.readFileSync(path.join(web, 'v3.html'), 'utf8');
  for (const id of ['permPanel', 'permList', 'permPresets', 'permStatus']) assert.match(html, new RegExp('id="' + id + '"'), id + ' must exist in v3.html');

  const elements = new Map();
  const el = id => {
    if (!elements.has(id)) elements.set(id, {value:'', textContent:'', innerHTML:'', disabled:false, hidden:false, checked:false, events:{},
      addEventListener(name, fn) { this.events[name] = fn; }, querySelectorAll() { return []; }});
    return elements.get(id);
  };
  const catalog = [
    {id:'git-local', label:'Local git', description:'checkout, merge', default:'allow', risk:'low'},
    {id:'git-push', label:'git push and remotes', description:'publishing code', default:'approve', risk:'high'},
  ];
  const presets = [{id:'push-only', label:'Protect git push only', description:'everything free but push'}];
  let tiers = {'git-local':'allow', 'git-push':'approve'};
  const settings = () => ({version:9, prompt_capture:'required', permission_catalog:catalog, permission_presets:presets, permission_tiers:{...tiers}});
  const posts = [];
  let confirmAnswer = true, confirms = [], failSave = false, admin = true;
  const ctx = vm.createContext({console, Promise, Set, Date, Number, JSON, Error,
    document:{getElementById:el, querySelectorAll:() => []},
    confirm:text => { confirms.push(text); return confirmAnswer; }});
  ctx.window = ctx;
  vm.runInContext(fs.readFileSync(path.join(web, 'admin.js'), 'utf8'), ctx);
  ctx.BAPAdmin.init({
    isAdmin:() => admin, isLive:() => true, requireAdminLogin() {},
    async getJSON(url) { return url.endsWith('/policy/settings') ? settings() : url.includes('recommendations') ? {recommendations:[]} : url.includes('escalation') ? {escalations:[]} : {version:1, digest:'d', policy_cedar:'', schema_json:'', kill_switch:false}; },
    async apiFetch(url, options) {
      const body = JSON.parse(options.body); posts.push(body);
      if (failSave) throw new Error('HTTP 403: unauthorized');
      if (body.permission_tier) tiers[body.permission_tier.id] = body.permission_tier.tier;
      if (body.permission_preset === 'push-only') tiers = {'git-local':'allow', 'git-push':'approve'};
      if (body.permission_reset) tiers = {'git-local':'allow', 'git-push':'approve'};
      return {json:async () => settings()};
    },
  });
  ctx.BAPAdmin.authChanged(); await flush();
  ctx.BAPAdmin.show(); await flush(); await flush();

  const list = el('permList').innerHTML;
  assert.match(list, /data-perm-id="git-push"/);
  assert.match(list, /git push and remotes/);
  assert.match(list, /<option value="approve" selected>Needs approval \(default\)/, 'push must show as gated by default');
  assert.match(el('permPresets').innerHTML, /data-perm-preset="push-only"/);
  assert.match(el('permPresets').innerHTML, /data-perm-reset="1"/);

  const target = (attrs, value) => ({target:{value, getAttribute:k => attrs[k] || null}});

  // Declining the confirmation of a loosening change sends nothing and puts the switch back.
  confirmAnswer = false;
  await el('permList').events.change(target({'data-perm-id':'git-push'}, 'allow')); await flush();
  assert.equal(confirms.length, 1);
  assert.equal(posts.length, 0, 'a declined change must not be sent');
  assert.match(el('permList').innerHTML, /<option value="approve" selected>/);

  // Accepting it posts exactly that one change.
  confirmAnswer = true; confirms = [];
  await el('permList').events.change(target({'data-perm-id':'git-push'}, 'allow')); await flush();
  assert.equal(confirms.length, 1);
  assert.match(confirms[0], /without approval for every machine/);
  assert.deepEqual(posts.pop(), {permission_tier:{id:'git-push', tier:'allow'}});
  assert.match(el('permList').innerHTML, /<option value="allow" selected>Allow/);

  // Tightening needs no confirmation.
  confirms = [];
  await el('permList').events.change(target({'data-perm-id':'git-push'}, 'approve')); await flush();
  assert.equal(confirms.length, 0);
  assert.deepEqual(posts.pop(), {permission_tier:{id:'git-push', tier:'approve'}});

  // Presets and reset.
  await el('permPresets').events.click(target({'data-perm-preset':'push-only'})); await flush();
  assert.deepEqual(posts.pop(), {permission_preset:'push-only'});
  await el('permPresets').events.click(target({'data-perm-reset':'1'})); await flush();
  assert.deepEqual(posts.pop(), {permission_reset:true});

  // A failed save is reported and the display returns to the server's value.
  failSave = true;
  await el('permList').events.change(target({'data-perm-id':'git-push'}, 'allow')); await flush();
  assert.match(el('permStatus').textContent, /Not saved: HTTP 403/);
  assert.match(el('permList').innerHTML, /<option value="approve" selected>/);

  // Signing out clears the switches.
  admin = false; ctx.BAPAdmin.authChanged();
  assert.equal(el('permList').innerHTML, '');
  console.log('V3 permission switches: passed');
}
main().catch(err => { console.error(err); process.exit(1); });
