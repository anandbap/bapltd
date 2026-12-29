// Run with node tests/test_v3_admin.cjs; no external packages required.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const flush = () => new Promise(resolve => setImmediate(resolve));

async function main() {
  const html = fs.readFileSync(path.join(__dirname, '../bap-controlplane/internal/dashboardui/web/v3.html'), 'utf8');
  assert.match(html, /id="navAdmin"/);
  assert.match(html, /src="\/dashboard\/admin.js"/);
  new vm.Script(html.match(/<script>([\s\S]*?)<\/script>/)[1]);
  const elements = new Map();
  const el = id => {
    if (!elements.has(id)) elements.set(id, {value:'', textContent:'', innerHTML:'', disabled:false, hidden:false, checked:false, events:{},
      addEventListener(name, fn) { this.events[name] = fn; }});
    return elements.get(id);
  };
  const promptRadios = [...html.matchAll(/<input\b(?=[^>]*\bname="promptMode")[^>]*>/g)].map(([markup]) => {
    const value = markup.match(/\bvalue="([^"]+)"/)[1];
    const radio = el('prompt-radio-' + value);
    radio.value = value; radio.checked = /\bchecked\b/.test(markup);
    return radio;
  });
  assert.deepEqual(promptRadios.map(r => r.value), ['required', 'user_controlled', 'off']);
  const selectPromptMode = value => {
    promptRadios.forEach(r => { r.checked = r.value === value; });
    promptRadios.find(r => r.checked).events.change();
  };
  let admin = false, live = true, gets = 0, changed = 0, failDecision = false;
  let promptMode = 'required', failPromptSave = false, unconfirmedPromptSave = false;
  let grantRules = {enforce:false, rules:[]};
  const calls = [];
  const policy = {version:3, digest:'fixture-digest', policy_cedar:'permit(principal, action, resource);', schema_json:'', kill_switch:true};
  const pending = {escalation_id:'esc-fixture', status:'PENDING', action:'fs:write', resource:'/workspace/report', reason:'<script>unsafe</script>', ephemeral_grant:'MUST_NOT_RENDER', requested_at:'2026-11-13T10:00:00Z'};
  const fixture = {escalations:[pending]};
  const recommendation = {id:'rec-fixture',asset_id:'asset/a',instance_id:'workstation',action:'dev:go:test',status:'pending',command_hint:'<img src=x onerror=alert(1)>',justification:'Run tests',occurrences:2};
  const ctx = vm.createContext({console, Promise, Set, Date, Number, JSON, Error, document:{getElementById:el,
    querySelectorAll(selector) {
      assert.equal(selector, 'input[name="promptMode"]', 'Add an explicit fixture for new DOM queries');
      return promptRadios;
    }}, confirm:()=>true});
  ctx.window = ctx;
  vm.runInContext(fs.readFileSync(path.join(__dirname, '../bap-controlplane/internal/dashboardui/web/admin.js'), 'utf8'), ctx);
  const deps = {
    isAdmin:()=>admin, isLive:()=>live, requireAdminLogin() {}, onDecision(){changed++;},
    async getJSON(url) { gets++; return url.endsWith('/policy/settings') ? {prompt_capture:promptMode, grant_rules:grantRules, sensitive_paths:['<b>.yml']} : url.includes('recommendations') ? {recommendations:[recommendation]} : url.includes('escalation') ? fixture : policy; },
    async apiFetch(url, options) {
      const body = options.body ? JSON.parse(options.body) : null; calls.push({url, body});
      if (url.endsWith('/policy/settings')) {
        if (body.sensitive_path) return {json:async()=>({sensitive_paths:body.sensitive_path.add ? [body.sensitive_path.add] : []})};
        if (body.grant_rules) { grantRules = body.grant_rules; return {json:async()=>({grant_rules:grantRules})}; }
        if (failPromptSave) throw new Error('HTTP 403: unauthorized');
        if (!unconfirmedPromptSave) promptMode = body.prompt_capture;
        return {json:async()=>({prompt_capture:promptMode})};
      }
      if (url.includes('/policy/recommendations/')) {
        if (failDecision) throw new Error('HTTP 403: unauthorized');
        recommendation.status = url.endsWith('/approve') ? 'approved' : 'rejected';
        return {json:async()=>({...recommendation})};
      }
      if (options.method === 'DELETE') { recommendation.status='revoked'; return {json:async()=>({approved_effects:{}})}; }
      if (url.endsWith('/resolve')) {
        if (failDecision) throw new Error('HTTP 403: unauthorized');
        pending.status = body.decision === 'approve' ? 'APPROVED' : 'DENIED';
        return {json:async()=>({status:pending.status})};
      }
      if (url.endsWith('/validate')) return {json:async()=>({valid:true,policy_count:1})};
      if (url.endsWith('/simulate')) return {json:async()=>({draft_policy_valid:true,total_evaluated:2,denied_to_allowed:1,allowed_to_denied:0,diff_items:[],
        replay:{since:'30d', events_read:3, truncated:true, commands_replayed:3, people:1, newly_denied:2, newly_allowed:0,
          days:[{day:'2026-12-27', runs:2}], rows:[{who:'a@example.test', runs:2, command:'<img src=x>', change:'denied'}],
          more_rows:0, unreplayable:['context.user_email'], permits_changed:false, workstations_behind:1}})};
      if (url.endsWith('/deploy')) return {json:async()=>({...policy,version:4,policy_cedar:body.policy_cedar})};
      throw new Error('Unexpected URL ' + url);
    }
  };
  ctx.BAPAdmin.init(deps);
  ctx.BAPAdmin.show(); await flush();
  assert.equal(gets, 0, 'Locked admin view must not load private requests');
  assert.equal(el('adminWorkspace').hidden, true);
  assert.ok(promptRadios.every(r => r.disabled));
  await el('promptSave').events.click();
  await ctx.BAPAdmin.resolve('esc-fixture', 'approve');
  assert.equal(calls.length, 0);

  admin = true; ctx.BAPAdmin.authChanged(); await flush();
  assert.equal(el('adminWorkspace').hidden, false);
  assert.equal(promptRadios.find(r => r.checked).value, 'required');
  assert.ok(promptRadios.every(r => !r.disabled));
  assert.equal(el('promptSave').disabled, true, 'Loaded unchanged setting cannot be saved');
  assert.match(el('spList').innerHTML, /&lt;b&gt;\.yml/, 'sensitive paths are shown escaped');
  el('spPath').value = ' infra/ ';
  await el('spAdd').events.click();
  assert.deepEqual(calls.pop().body, {sensitive_path:{add:'infra/'}});
  await el('spList').events.click({target:{getAttribute:() => 'infra/'}});
  assert.deepEqual(calls.pop().body, {sensitive_path:{remove:'infra/'}});
  assert.equal(el('spList').innerHTML, '');
  selectPromptMode('off');
  assert.equal(el('promptSave').disabled, false);
  failPromptSave = true;
  await el('promptSave').events.click();
  assert.equal(promptMode, 'required');
  assert.match(el('promptStatus').textContent, /Not saved/);
  failPromptSave = false; unconfirmedPromptSave = true;
  await el('promptSave').events.click();
  assert.match(el('promptStatus').textContent, /did not confirm/);
  unconfirmedPromptSave = false;
  await el('promptSave').events.click();
  assert.equal(promptMode, 'off');
  assert.equal(calls.filter(c=>c.url.endsWith('/policy/settings')).at(-1).body.prompt_capture, 'off');
  assert.match(el('promptStatus').textContent, /Saved/);
  assert.equal(el('promptSave').disabled, true);

  // Agent grant rules: add, enforce, remove. Every change is confirmed by the server.
  const lastRules = () => calls.filter(c => c.body && c.body.grant_rules).at(-1).body.grant_rules;
  assert.match(el('grStatus').textContent, /Not enforced/);
  el('grAgent').value = 'finance-agent'; el('grAction').value = 'financial.records.read'; el('grResource').value = '<b>/api</b>';
  await el('grAdd').events.click();
  assert.equal(lastRules().rules.length, 1);
  assert.equal(el('grAgent').value, '');
  assert.match(el('grList').innerHTML, /&lt;b&gt;/);
  el('grEnforce').checked = true;
  await el('grEnforce').events.change();
  assert.equal(lastRules().enforce, true);
  assert.match(el('grStatus').textContent, /Enforced: only/);
  await el('grList').events.click({target:{getAttribute: () => '0'}});
  assert.equal(lastRules().rules.length, 0);
  assert.match(el('grStatus').textContent, /every agent grant is refused/);
  assert.match(el('approvalList').innerHTML, /&lt;script&gt;/);
  assert.doesNotMatch(el('approvalList').innerHTML, /MUST_NOT_RENDER/);
  el('approvalReviewer').value = 'reviewer@example.test'; el('approvalTTL').value = '300';
  failDecision = true;
  await ctx.BAPAdmin.resolve('esc-fixture', 'approve');
  assert.equal(pending.status, 'PENDING');
  assert.equal(changed, 0, 'Do not claim approval before server confirmation');
  assert.match(el('approvalsStatus').textContent, /Decision not confirmed/);
  failDecision = false;
  await ctx.BAPAdmin.resolve('esc-fixture', 'approve');
  assert.equal(changed, 1);
  const decision = calls.find(c=>c.url.endsWith('/resolve')).body;
  assert.equal(decision.escalation_id, 'esc-fixture');
  assert.equal(decision.decision, 'approve');
  assert.equal(decision.reviewer_email, 'reviewer@example.test');
  assert.equal(decision.ttl_seconds, 300);

  assert.match(el('recommendationList').innerHTML, /&lt;img/);
  assert.doesNotMatch(el('recommendationList').innerHTML, /<img/);
  failDecision = true;
  await ctx.BAPAdmin.decideRecommendation('rec-fixture','approve');
  assert.equal(recommendation.status, 'pending');
  assert.match(el('recommendationsStatus').textContent, /Decision not confirmed/);
  failDecision = false;
  el('recommendationNote').value = 'Reviewed local tests';
  await ctx.BAPAdmin.decideRecommendation('rec-fixture','approve');
  assert.equal(recommendation.status, 'approved');
  assert.equal(calls.filter(c=>c.url.endsWith('/rec-fixture/approve')).at(-1).body.note, 'Reviewed local tests');
  await ctx.BAPAdmin.decideRecommendation('rec-fixture','revoke');
  assert.equal(recommendation.status, 'revoked');
  assert.ok(calls.some(c=>c.url.includes('asset_id=asset%2Fa&action=dev%3Ago%3Atest')));

  el('policyScenarios').value = '[]';
  el('policyReason').value = 'Reviewed narrower workspace policy';
  await ctx.BAPAdmin.validate();
  assert.equal(el('policyDeploy').disabled, true, 'Validation alone is insufficient');
  await ctx.BAPAdmin.simulate();
  assert.equal(el('policyDeploy').disabled, false);
  assert.equal(calls.filter(c => c.url.endsWith('/simulate')).at(-1).body.since, '30d');
  const shown = el('policyReplay').innerHTML;
  assert.match(shown, /a@example\.test/);
  assert.match(shown, /&lt;img src=x&gt;/);
  assert.doesNotMatch(shown, /<img/);
  assert.match(shown, /context\.user_email/);
  assert.match(shown, /newest 3 records/);
  assert.match(shown, /may have records/);
  el('policySince').value = '7d'; el('policySince').events.change();
  assert.equal(el('policyDeploy').disabled, true, 'A changed window needs a new simulation');
  assert.equal(el('policyReplay').innerHTML, '');
  await ctx.BAPAdmin.simulate();
  el('policyDraft').value += '\n// edited after review'; el('policyDraft').events.input();
  assert.equal(el('policyDeploy').disabled, true, 'Editing invalidates prior validation and simulation');
  assert.equal(el('policyReplay').innerHTML, '', 'A changed draft must not keep the old answer');
  await ctx.BAPAdmin.validate(); await ctx.BAPAdmin.simulate(); await ctx.BAPAdmin.deploy();
  const deploy = calls.find(c=>c.url.endsWith('/deploy')).body;
  assert.equal(deploy.expected_version, 3);
  assert.equal(deploy.kill_switch, true, 'Policy editing must preserve fleet freeze');
  assert.match(el('policyResult').textContent, /version 4 deployed/);

  // Danger zone: nothing is sent until the risk box is ticked; the tick is the confirmation.
  const danger = {danger:{options:[{id:'audit-mode',title:'Audit',consequence:'Records only'}], on:{}}, enrolled_assets:{'wkstn-1':'asset-1'}};
  const realFetch = deps.apiFetch, realGet = deps.getJSON;
  const sent = [];
  deps.apiFetch = async (url, options) => { sent.push(JSON.parse(options.body)); return {json:async()=>danger}; };
  deps.getJSON = async url => url.endsWith('/policy/settings') ? danger :
    url.endsWith('/admin/events') ? {events:[{kind:'heartbeat',machine:'<img>',detail:'session s',count:3,last:'2026-12-19T10:00:00Z'}]} : realGet(url);
  ctx.BAPAdmin.authChanged(); await flush();
  el('dzAsset').value = 'asset-1'; el('dzOption').value = 'audit-mode'; el('dzHours').value = '2'; el('dzReason').value = 'testing';
  el('dzAsset').events.change();
  assert.equal(el('dzHours').value, '1', 'A new machine starts from the defaults');
  await el('dzOn').events.click();
  assert.equal(sent.length, 0, 'Nothing is sent without accepting the risk');
  el('dzAccept').checked = true;
  await el('dzOn').events.click(); await flush();
  assert.deepEqual(sent[0].danger, {asset_id:'asset-1', option:'audit-mode', enabled:true, hours:1, reason:'Development testing', confirm:'asset-1'});
  assert.equal(el('dzAccept').checked, false, 'Accepting the risk does not carry over');

  // Events: loaded only while the tab is open, and escaped.
  ctx.setInterval = () => 1; ctx.clearInterval = () => {};
  ctx.BAPAdmin.events(true); await flush();
  assert.match(el('evRows').innerHTML, /Heartbeat/);
  assert.doesNotMatch(el('evRows').innerHTML, /<img>/);
  ctx.BAPAdmin.events(false);
  deps.apiFetch = realFetch; deps.getJSON = realGet;

  const beforeDemo = calls.length;
  live = false; ctx.BAPAdmin.authChanged();
  await ctx.BAPAdmin.validate(); await ctx.BAPAdmin.resolve('esc-fixture', 'deny');
  await ctx.BAPAdmin.decideRecommendation('rec-fixture','approve');
  assert.equal(calls.length, beforeDemo, 'Demo mode cannot mutate the live backend');
  await el('promptSave').events.click();
  assert.equal(calls.length, beforeDemo, 'Demo mode cannot change prompt reporting');
  assert.equal(el('adminWorkspace').hidden, true);
  assert.ok(promptRadios.every(r => r.disabled));
  assert.equal(el('promptStatus').textContent, 'Not loaded.');

  // Responses issued under an old admin session cannot repopulate a logged-out view.
  live = true; admin = true;
  let release;
  deps.getJSON = url => url.includes('/current') ? new Promise(resolve=>{release=resolve;}) : Promise.resolve(fixture);
  ctx.BAPAdmin.authChanged(); await flush();
  admin = false; ctx.BAPAdmin.authChanged(); release(policy); await flush();
  assert.equal(el('policyDraft').value, '');
  assert.equal(el('approvalList').innerHTML, '');
  assert.equal(el('recommendationList').innerHTML, '');
  assert.equal(el('adminWorkspace').hidden, true);
  console.log('V3 admin policies and HITL approvals: passed');
}
main().catch(err=>{console.error(err);process.exitCode=1;});
