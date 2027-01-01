(function (root) {
  'use strict';
  var deps, visible = false, epoch = 0, bundle = null, validated = '', simulated = '', busy = false;
  var requests = [], deciding = new Set();
  var $ = function (id) { return document.getElementById(id); };
  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]; }); }
  function authorized() { return !!(deps && deps.isAdmin() && deps.isLive()); }
  function draftKey() { return JSON.stringify([$('policyDraft').value, $('policySchema').value]); }
  function showMessage(id, value) { $(id).textContent = value; }
  function controls() {
    var allow = authorized();
    $('adminLocked').hidden = !!(deps && deps.isAdmin());
    $('adminModeNotice').hidden = !(deps && deps.isAdmin() && !deps.isLive());
    $('adminWorkspace').hidden = !allow;
    ['policyValidate','policySimulate','policyReload','approvalsRefresh'].forEach(function (id) { $(id).disabled = !allow || busy; });
    $('policyDeploy').disabled = !allow || busy || !bundle || validated !== draftKey() || simulated !== draftKey() || !$('policyReason').value.trim();
    promptControls();
    grantControls();
  }
  function post(url, data) {
    if (!authorized()) return Promise.reject(new Error('Verify your admin token and switch to Live mode.'));
    return deps.apiFetch(url, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(data)}).then(function (r) { return r.json(); });
  }
  var promptMode = null, promptBusy = false;
  function promptRadios() { return Array.prototype.slice.call(document.querySelectorAll('input[name="promptMode"]')); }
  function promptSelected() { var r = promptRadios().filter(function (x) { return x.checked; })[0]; return r ? r.value : 'required'; }
  function promptControls() {
    var allow = authorized() && !promptBusy;
    promptRadios().forEach(function (r) { r.disabled = !allow; });
    $('promptSave').disabled = !allow || promptSelected() === promptMode;
  }
  function renderPromptMode(mode) {
    promptMode = mode;
    promptRadios().forEach(function (r) { r.checked = r.value === mode; });
    var label = {required: 'On for everyone', user_controlled: 'User controlled', off: 'Off'}[mode] || mode;
    showMessage('promptStatus', 'Current setting: ' + label + '.');
    promptControls();
  }
  function renderWriteApproval(wa) {
    if (!wa) return;
    if ($('waApprover')) $('waApprover').value = wa.approver || 'other_person';
    if ($('waMaxAge')) $('waMaxAge').value = wa.sign_in_max_age_seconds || 300;
    if ($('waEnforce')) $('waEnforce').checked = !!wa.enforce;
    if ($('waStatus')) showMessage('waStatus', 'Approver: ' + (wa.approver || 'other_person') + ' · max age: ' + (wa.sign_in_max_age_seconds || 300) + 's · enforce: ' + (!!wa.enforce));
  }
  function saveWriteApproval() {
    if (!authorized()) return Promise.resolve();
    var approver = $('waApprover') ? $('waApprover').value : 'other_person';
    var maxAge = $('waMaxAge') ? parseInt($('waMaxAge').value, 10) || 300 : 300;
    var enforce = $('waEnforce') ? !!$('waEnforce').checked : false;
    showMessage('waStatus', 'Saving...');
    return post('/api/v1/admin/policy/settings', {write_approval: {approver: approver, sign_in_max_age_seconds: maxAge, enforce: enforce}})
      .then(function (data) { renderWriteApproval(data && data.write_approval); showMessage('waStatus', $('waStatus').textContent + ' (Saved)'); })
      .catch(function (err) { showMessage('waStatus', 'Not saved: ' + err.message); });
  }
  var grantRules = null, grantBusy = false;
  function grantControls() {
    var off = !authorized() || grantBusy || !grantRules;
    ['grEnforce', 'grAgent', 'grAction', 'grResource', 'grMonths', 'grAdd'].forEach(function (id) { if ($(id)) $(id).disabled = off; });
  }
  function renderGrantRules(data) {
    if (!data || !data.grant_rules || !$('grList')) return;
    grantRules = {enforce: !!data.grant_rules.enforce, rules: data.grant_rules.rules || []};
    $('grEnforce').checked = grantRules.enforce;
    $('grList').innerHTML = grantRules.rules.length ? '<table style="width:100%"><thead><tr><th align="left">Agent type</th><th align="left">Action</th><th align="left">Resource</th><th align="left">Until</th><th></th></tr></thead><tbody>' +
      grantRules.rules.map(function (r, i) {
        return '<tr><td>' + esc(r.agent_type) + '</td><td><code>' + esc(r.action) + '</code></td><td><code>' + esc(r.resource) + '</code></td>' +
          '<td>' + (new Date(r.until) > new Date() ? esc(new Date(r.until).toLocaleDateString()) : '<b>EXPIRED</b>') + '</td>' +
          '<td align="right"><button class="btn" data-gr-remove="' + i + '">Remove</button></td></tr>';
      }).join('') + '</tbody></table>' : '<p>No rules yet.</p>';
    showMessage('grStatus', !grantRules.enforce ? 'WARNING: Not enforced. Any registered workstation can be granted anything its registration allows. Tick Enforce to turn the rules on.' :
      grantRules.rules.length ? 'Enforced: only the operations listed above can be granted.' : 'Enforced with no rules: every agent grant is refused.');
    grantControls();
  }
  function saveGrantRules(next, confirmText) {
    if (!authorized() || grantBusy || !grantRules) return Promise.resolve();
    if (confirmText && !root.confirm(confirmText)) { renderGrantRules({grant_rules: grantRules}); return Promise.resolve(); }
    var run = epoch;
    grantBusy = true; grantControls(); showMessage('grStatus', 'Saving...');
    return post('/api/v1/admin/policy/settings', {grant_rules: next}).then(function (data) {
      if (run !== epoch) return false;
      if (!data || !data.grant_rules) throw new Error((data && (data.error || data.message)) || 'the control plane did not confirm the change');
      renderGrantRules(data);
      showMessage('grStatus', $('grStatus').textContent + ' Saved.');
      return true;
    }).catch(function (err) { if (run === epoch) { renderGrantRules({grant_rules: grantRules}); showMessage('grStatus', 'Not saved: ' + err.message); } return false; })
      .finally(function () { if (run === epoch) { grantBusy = false; grantControls(); } });
  }
  function onGrantEnforce() {
    if (!grantRules) return Promise.resolve();
    var on = !!$('grEnforce').checked;
    return saveGrantRules({enforce: on, rules: grantRules.rules},
      on ? 'Enforce grant rules? Anything not listed is refused, and grants that agents already hold are revoked.' :
        'Stop enforcing grant rules? Agents can then be granted anything their workstation permits.');
  }
  function addGrantRule() {
    if (!grantRules) return Promise.resolve();
    var rule = {agent_type: $('grAgent').value.trim(), action: $('grAction').value.trim(), resource: $('grResource').value.trim(), months: Number($('grMonths').value) || 1};
    if (!rule.agent_type || !rule.action || !rule.resource) { showMessage('grStatus', 'Enter an agent type, an action and a resource.'); return Promise.resolve(); }
    var saved = saveGrantRules({enforce: grantRules.enforce, rules: grantRules.rules.concat([rule])});
    return saved.then(function (ok) { if (ok) $('grAgent').value = $('grAction').value = $('grResource').value = ''; });
  }
  function onGrantRemove(event) {
    var b = event.target, i = b && b.getAttribute && b.getAttribute('data-gr-remove');
    if (i === null || i === undefined || i === false || !grantRules || !grantRules.rules[+i]) return Promise.resolve();
    var rule = grantRules.rules[+i];
    return saveGrantRules({enforce: grantRules.enforce, rules: grantRules.rules.filter(function (_, n) { return n !== +i; })},
      grantRules.enforce ? 'Remove this rule? ' + rule.agent_type + ' loses ' + rule.action + ' and its grants are revoked now.' : '');
  }
  var evShown = false, evTimer = null, evList = [];
  var EV_LABEL = {heartbeat: ['Heartbeat', 'off'], policy_sync: ['Policy sync', 'g'], check_in: ['Check-in', 'g'], sweep: ['Audit sweep', 'g'],
    register: ['Registered', 'g'], instance: ['Agent instance', 'g'],deregister: ['Signed out', 'a'], refused: ['Refused', 'r'], admin: ['Admin change', 'a']};
  function renderEvents() {
    var kind = $('evKind').value, q = $('evSearch').value.trim().toLowerCase();
    var rows = evList.filter(function (e) {
      return (!kind || e.kind === kind) && (!q || [e.name, e.machine, e.detail].join(' ').toLowerCase().indexOf(q) >= 0);
    });
    $('evRows').innerHTML = rows.slice(0, 300).map(function (e) {
      var label = EV_LABEL[e.kind] || [e.kind, 'off'];
      return '<tr><td style="white-space:nowrap">' + esc(new Date(e.last).toLocaleString()) + '</td><td><span class="pill ' + label[1] + '">' + esc(label[0]) + '</span></td>' +
        '<td>' + esc(e.name || '') + '<br><small>' + esc(e.machine || '') + '</small></td><td>' + esc(e.detail || '') + '</td><td>' + esc(e.count) + '</td></tr>';
    }).join('') || '<tr><td colspan="5">No matching events.</td></tr>';
    showMessage('evStatus', rows.length + ' of ' + evList.length + ' rows' + (rows.length > 300 ? ', showing the newest 300' : '') + ' · refreshes every 5s');
  }
  function loadEvents() {
    if (!evShown || !authorized()) return Promise.resolve();
    var run = epoch;
    return deps.getJSON('/api/v1/admin/events').then(function (data) {
      if (run !== epoch || !evShown) return;
      evList = data.events || []; renderEvents();
    }).catch(function (err) { if (run === epoch) showMessage('evStatus', 'Could not load events: ' + err.message); });
  }
  // Poll only while the tab is open and an admin is signed in.
  function refreshEventsView() {
    if (!$('evRows')) return;
    if (evTimer) { root.clearInterval(evTimer); evTimer = null; }
    var allow = authorized();
    $('evLocked').hidden = allow;
    $('evWorkspace').hidden = !allow;
    if (!allow) { evList = []; $('evRows').innerHTML = ''; showMessage('evStatus', 'Not loaded.'); return; }
    if (evShown) { loadEvents(); evTimer = root.setInterval(loadEvents, 5000); }
  }
  function loadPromptMode() {
    if (!authorized()) return Promise.resolve();
    var run = epoch;
    return deps.getJSON('/api/v1/admin/policy/settings').then(function (data) {
      if (run === epoch) {
        renderPromptMode(data.prompt_capture || 'required');
        renderWriteApproval(data.write_approval);
        renderGrantRules(data);
        renderSensitive(data);
      }
    }).catch(function (err) { if (run === epoch) showMessage('promptStatus', 'Could not load prompt reporting setting: ' + err.message); });
  }
  function savePromptMode() {
    if (!authorized() || promptBusy) return Promise.resolve();
    var run = epoch, want = promptSelected();
    promptBusy = true; promptControls(); showMessage('promptStatus', 'Saving...');
    return post('/api/v1/admin/policy/settings', {prompt_capture: want}).then(function (data) {
      if (run !== epoch) return;
      if (!data || data.prompt_capture !== want) throw new Error((data && (data.error || data.message)) || 'the control plane did not confirm the change');
      renderPromptMode(data.prompt_capture);
      showMessage('promptStatus', $('promptStatus').textContent + ' Saved; machines pick it up on their next policy sync.');
    }).catch(function (err) { if (run === epoch) { showMessage('promptStatus', 'Not saved: ' + err.message); } })
      .finally(function () { if (run === epoch) { promptBusy = false; promptControls(); } });
  }
  var spBusy = false;
  function spControls() {
    var allow = authorized() && !spBusy;
    $('spAdd').disabled = !allow;
    Array.prototype.forEach.call($('spList').querySelectorAll ? $('spList').querySelectorAll('button') : [], function (el) { el.disabled = !allow; });
  }
  function renderSensitive(data) {
    if (!data || !$('spList')) return;
    var list = data.sensitive_paths || [];
    $('spList').innerHTML = list.map(function (p) {
      return '<div style="display:flex;gap:12px;align-items:center;justify-content:space-between;margin:8px 0">' +
        '<code>' + esc(p) + '</code><button class="btn" data-sp-remove="' + esc(p) + '">Remove</button></div>';
    }).join('');
    showMessage('spStatus', list.length ? list.length + ' added path(s).' : 'Only the built-in CI files.');
    spControls();
  }
  function saveSensitive(body) {
    if (!authorized() || spBusy) return Promise.resolve();
    var run = epoch;
    spBusy = true; spControls(); showMessage('spStatus', 'Saving...');
    return post('/api/v1/admin/policy/settings', {sensitive_path: body}).then(function (data) {
      if (run !== epoch) return;
      if (!data || !data.sensitive_paths) throw new Error((data && (data.error || data.message)) || 'the control plane did not confirm the change');
      renderSensitive(data);
      if (body.add) $('spPath').value = '';
    }).catch(function (err) { if (run === epoch) showMessage('spStatus', 'Not saved: ' + err.message); })
      .finally(function () { if (run === epoch) { spBusy = false; spControls(); } });
  }
  function addSensitive() {
    var path = $('spPath').value.trim();
    return path ? saveSensitive({add: path}) : Promise.resolve();
  }
  function onSensitiveClick(event) {
    var b = event.target && event.target.closest ? event.target.closest('button') : event.target;
    var path = b && b.getAttribute && b.getAttribute('data-sp-remove');
    if (!path || !root.confirm('Stop asking before an agent changes "' + path + '"?')) return Promise.resolve();
    return saveSensitive({remove: path});
  }
  function clearReplay() { $('policyReplay').innerHTML = ''; }
  function renderReplay(r) {
    var warn = [];
    if ((r.unreplayable || []).length) warn.push('History does not hold ' + r.unreplayable.join(', ') + ', so these numbers are not reliable for this rule.');
    if (r.permits_changed) warn.push('This draft changes permit rules. Only the effect of forbid rules is replayed.');
    if (r.truncated) warn.push('Only the newest ' + r.events_read + ' records were read.');
    if (r.workstations_behind) warn.push(r.workstations_behind + ' workstation(s) may have records that are not here yet. Request a sync, then simulate again.');
    var html = warn.map(function (w) { return '<p style="border-left:3px solid #bf8700;padding-left:8px">' + esc(w) + '</p>'; }).join('');
    if (!r.newly_denied && !r.newly_allowed) {
      var none = r.permits_changed || (r.unreplayable || []).length ? 'No change found from the rules that could be replayed' : 'No recorded command changes';
      $('policyReplay').innerHTML = html + '<p>' + none + ' (' + esc(r.commands_replayed) + ' replayed).</p>';
      return;
    }
    function figure(label, n) { return '<div><small>' + label + '</small><div style="font-size:24px">' + esc(n) + '</div></div>'; }
    var days = r.days || [], peak = Math.max.apply(null, days.map(function (d) { return d.runs; }).concat(1));
    html += '<div style="display:flex;gap:32px;flex-wrap:wrap">' + figure('People affected', r.people) + figure('Runs newly denied', r.newly_denied) + figure('Runs newly allowed', r.newly_allowed) + '</div>' +
      '<div role="img" aria-label="Affected runs per day, ' + esc(peak) + ' at most" style="display:flex;align-items:flex-end;gap:2px;height:56px;margin:8px 0">' +
      days.map(function (d) { return '<div title="' + esc(d.day + ': ' + d.runs) + '" style="flex:1;background:#0969da;height:' + Math.round(100 * d.runs / peak) + '%"></div>'; }).join('') + '</div>' +
      '<small>Affected runs per day, ' + esc(peak) + ' at most</small>' +
      '<table class="hist"><thead><tr><th>Who</th><th>Runs</th><th>Usual command</th><th>Change</th></tr></thead><tbody>' +
      (r.rows || []).map(function (row) {
        return '<tr><td>' + esc(row.who) + '</td><td>' + esc(row.runs) + '</td><td class="mono">' + esc(row.command) + '</td><td>' + (row.change === 'denied' ? 'Newly denied' : 'Newly allowed') + '</td></tr>';
      }).join('') + '</tbody></table>' + (r.more_rows ? '<small>' + esc(r.more_rows) + ' more rows not shown.</small>' : '');
    $('policyReplay').innerHTML = html;
  }
  function changeDraft() { validated = simulated = ''; clearReplay(); showMessage('policyResult', 'Draft changed. Validate and simulate again before deployment.'); controls(); }
  function renderRequests() {
    $('approvalList').innerHTML = requests.map(function (r) {
      var pending = String(r.status).toUpperCase() === 'PENDING';
      var id = String(r.escalation_id || '');
      var from = r.requester || {};
      var workstation = from.instance_id ? [from.instance_id, from.app_id, from.user_email].filter(Boolean).join(' / ') : 'No enrolled workstation recorded';
      return '<article class="panel" data-approval-id="' + esc(id) + '"><h3>' + esc(r.action) + ' <span class="chip">' + esc(r.status) + '</span></h3>' +
        '<dl><dt>Resource</dt><dd>' + esc(r.resource) + '</dd><dt>Agent / session</dt><dd>' + esc(r.agent_id) + ' / ' + esc(r.session_id) + '</dd><dt>Workstation</dt><dd>' + esc(workstation) + '</dd>' +
        '<dt>Reason</dt><dd>' + esc(r.reason) + '</dd><dt>Risk</dt><dd>' + esc(r.risk_rating) + '</dd><dt>Requested</dt><dd>' + esc(r.requested_at) + '</dd>' +
        (r.reviewer_email ? '<dt>Reviewer (typed, not verified)</dt><dd>' + esc(r.reviewer_email) + '</dd>' : '') +
        (r.expires_at ? '<dt>Grant expires</dt><dd>' + esc(r.expires_at) + '</dd>' : '') + '</dl>' +
        (pending ? '<div class="btns"><button class="btn" data-approval-decision="approve" data-approval-id="' + esc(id) + '"' + (deciding.has(id) ? ' disabled' : '') + '>Approve</button>' +
        '<button class="btn" data-approval-decision="deny" data-approval-id="' + esc(id) + '"' + (deciding.has(id) ? ' disabled' : '') + '>Deny</button></div>' : '') + '</article>';
    }).join('');
  }
  function loadRequests() {
    if (!authorized()) return Promise.resolve();
    var run = epoch;
    showMessage('approvalsStatus', 'Loading requests…');
    return deps.getJSON('/api/v1/escalation/requests').then(function (data) {
      if (run !== epoch || !authorized()) return;
      requests = (data.escalations || []).slice().sort(function (a,b) {
        var pending = Number(b.status === 'PENDING') - Number(a.status === 'PENDING');
        return pending || Date.parse(b.requested_at) - Date.parse(a.requested_at);
      });
      renderRequests();
      var pending = requests.filter(function (r) { return r.status === 'PENDING'; }).length;
      showMessage('approvalsStatus', requests.length ? pending + ' pending · ' + requests.length + ' total requests' : 'No control-plane approval requests.');
    }).catch(function (err) { if (run === epoch) showMessage('approvalsStatus', 'Could not load approvals: ' + err.message); });
  }
  function resolveRequest(id, decision) {
    if (!authorized() || deciding.has(id)) return Promise.resolve();
    var reviewer = $('approvalReviewer').value.trim(), ttl = Number($('approvalTTL').value);
    if (!reviewer || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(reviewer)) {
      showMessage('approvalsStatus', 'Enter your reviewer email before recording a decision.'); return Promise.resolve();
    }
    if (!Number.isInteger(ttl) || ttl < 1 || ttl > 900) { showMessage('approvalsStatus', 'Choose a lifetime from 1 to 900 seconds.'); return Promise.resolve(); }
    if (!requests.some(function (r) { return r.escalation_id === id && r.status === 'PENDING'; })) return Promise.resolve();
    if (!root.confirm((decision === 'approve' ? 'Approve for ' + ttl + ' seconds' : 'Deny') + ' request ' + id + '?')) return Promise.resolve();
    var run = epoch;
    deciding.add(id); renderRequests();
    return post('/api/v1/escalation/resolve', {escalation_id:id, decision:decision, reviewer_email:reviewer, ttl_seconds:ttl}).then(function (data) {
      if (run !== epoch || !authorized()) return;
      if (data.status !== (decision === 'approve' ? 'APPROVED' : 'DENIED')) throw new Error('The server did not confirm this decision.');
      return loadRequests().then(function () {
        if (run !== epoch) return;
        showMessage('approvalsStatus', 'Server recorded ' + data.status.toLowerCase() + ' for ' + id + '.');
        if (deps.onDecision) deps.onDecision();
      });
    }).catch(function (err) { if (run === epoch) showMessage('approvalsStatus', 'Decision not confirmed: ' + err.message + '. Refresh before retrying.'); })
      .finally(function () { deciding.delete(id); if (run === epoch) renderRequests(); });
  }
  function loadPolicy() {
    if (!authorized()) return Promise.resolve();
    if (bundle && ($('policyDraft').value !== bundle.policy_cedar || $('policySchema').value !== (bundle.schema_json || '')) && !root.confirm('Discard the edited policy draft and reload?')) return Promise.resolve();
    var run = epoch;
    return deps.getJSON('/api/v1/policies/cedar/current').then(function (data) {
      if (run !== epoch || !authorized()) return;
      bundle = data; validated = simulated = ''; clearReplay();
      $('policyDraft').value = data.policy_cedar || '';
      $('policySchema').value = data.schema_json || '';
      showMessage('policyVersion', 'Version ' + data.version + ' · ' + (data.digest || '') + ' · Fleet freeze: ' + (data.kill_switch ? 'active' : 'off'));
      showMessage('policyResult', 'Current policy loaded. Edit, validate, and simulate before deployment.'); controls();
    }).catch(function (err) { if (run === epoch) showMessage('policyResult', 'Could not load policy: ' + err.message); });
  }
  function validatePolicy() {
    if (!authorized() || busy) return Promise.resolve();
    var run = epoch, key = draftKey();
    validated = simulated = ''; busy = true; controls();
    return post('/api/v1/policies/cedar/validate', {policy_cedar:$('policyDraft').value, schema_json:$('policySchema').value}).then(function (data) {
      if (run !== epoch || key !== draftKey() || !authorized()) return;
      if (data.valid) { validated = key; showMessage('policyResult', 'Valid Cedar policy · ' + data.policy_count + ' rules. Simulate the impact next.'); }
      else showMessage('policyResult', 'Validation failed:\n' + (data.errors || []).map(function (e) { return 'Line ' + e.line + ': ' + e.message; }).join('\n'));
    }).catch(function (err) { if (run === epoch) showMessage('policyResult', 'Validation failed: ' + err.message); })
      .finally(function () { if (run === epoch) { busy = false; controls(); } });
  }
  function simulatePolicy() {
    if (!authorized() || busy) return Promise.resolve();
    var run = epoch, key = draftKey(), scenarios, scenarioText = $('policyScenarios').value, since = $('policySince').value;
    simulated = '';
    clearReplay();
    if (validated !== key) { showMessage('policyResult', 'Validate this draft before simulation.'); controls(); return Promise.resolve(); }
    try { scenarios = JSON.parse($('policyScenarios').value || '[]'); if (!Array.isArray(scenarios)) throw new Error('Expected an array.'); }
    catch (err) { showMessage('policyResult', 'Invalid scenario JSON: ' + err.message); controls(); return Promise.resolve(); }
    busy = true; controls();
    return post('/api/v1/policies/cedar/simulate', {draft_policy:$('policyDraft').value, scenarios:scenarios, since:since || '30d'}).then(function (data) {
      if (run !== epoch || key !== draftKey() || scenarioText !== $('policyScenarios').value || since !== $('policySince').value || !authorized()) return;
      if (!data.draft_policy_valid || !(data.total_evaluated || (data.replay && data.replay.commands_replayed))) throw new Error('No successful simulation. Add scenarios if there are no recorded commands.');
      simulated = key;
      if (data.replay) renderReplay(data.replay);
      showMessage('policyResult', !data.total_evaluated ? 'Simulation complete. Recorded commands are below.' :
        'Your scenarios: ' + data.total_evaluated + ' evaluated · ' + data.denied_to_allowed + ' newly allowed · ' + data.allowed_to_denied + ' newly denied.\n' +
        (data.diff_items || []).filter(function (r) { return r.diff_type !== 'UNCHANGED'; }).map(function (r) { return r.current_decision + ' → ' + r.draft_decision + ': ' + r.command; }).join('\n'));
    }).catch(function (err) { if (run === epoch) showMessage('policyResult', 'Simulation failed: ' + err.message); })
      .finally(function () { if (run === epoch) { busy = false; controls(); } });
  }
  function deployPolicy() {
    controls();
    if ($('policyDeploy').disabled) return Promise.resolve();
    if (!root.confirm('Deploy the reviewed policy to the control plane? Enrolled edges receive it on policy sync.')) return Promise.resolve();
    var run = epoch;
    busy = true; controls();
    return post('/api/v1/policies/cedar/deploy', {policy_cedar:$('policyDraft').value, schema_json:$('policySchema').value,
      kill_switch:bundle.kill_switch, expected_version:bundle.version, reason:$('policyReason').value.trim()}).then(function (data) {
      if (run !== epoch || !authorized()) return;
      bundle = data; validated = simulated = ''; clearReplay();
      showMessage('policyVersion', 'Version ' + data.version + ' · ' + data.digest);
      showMessage('policyResult', 'Policy version ' + data.version + ' deployed. Edge rollout completes through policy sync.');
    }).catch(function (err) { if (run === epoch) showMessage('policyResult', 'Deployment not confirmed: ' + err.message); })
      .finally(function () { if (run === epoch) { busy = false; controls(); } });
  }
  function authChanged() {
    if (!deps) return;
    epoch++; bundle = null; requests = []; validated = simulated = ''; busy = false; deciding.clear();
    promptMode = null; promptBusy = false; showMessage('promptStatus', 'Not loaded.');
    grantRules = null; grantBusy = false; if ($('grList')) { $('grList').innerHTML = ''; $('grEnforce').checked = false; showMessage('grStatus', 'Not loaded.'); }
    refreshEventsView();
    spBusy = false; if ($('spList')) { $('spList').innerHTML = ''; showMessage('spStatus', 'Not loaded.'); }
    ['policyDraft','policySchema','policyReason','approvalReviewer'].forEach(function (id) { $(id).value = ''; });
    $('approvalList').innerHTML = ''; showMessage('policyVersion', 'Current policy not loaded.'); showMessage('policyResult', ''); clearReplay();
    showMessage('approvalsStatus', 'No requests loaded.'); controls();
    if (visible && authorized()) { loadPolicy(); loadRequests(); loadPromptMode(); }
  }
  root.BAPAdmin = {
    init: function (options) {
      deps = options;
      $('adminUnlock').addEventListener('click', deps.requireAdminLogin);
      $('policyReload').addEventListener('click', loadPolicy);
      $('promptSave').addEventListener('click', savePromptMode);
      if ($('spList')) { $('spAdd').addEventListener('click', addSensitive); $('spList').addEventListener('click', onSensitiveClick); }
      if ($('waSave')) $('waSave').addEventListener('click', saveWriteApproval);
      if ($('grList')) { $('grEnforce').addEventListener('change', onGrantEnforce); $('grAdd').addEventListener('click', addGrantRule); $('grList').addEventListener('click', onGrantRemove); }
      if ($('evRows')) {
        $('evUnlock').addEventListener('click', deps.requireAdminLogin);
        $('evKind').addEventListener('change', renderEvents);
        $('evSearch').addEventListener('input', renderEvents);
      }
      promptRadios().forEach(function (r) { r.addEventListener('change', promptControls); });
      $('approvalsRefresh').addEventListener('click', loadRequests);
      $('policyValidate').addEventListener('click', validatePolicy);
      $('policySimulate').addEventListener('click', simulatePolicy);
      $('policyDeploy').addEventListener('click', deployPolicy);
      ['policyDraft','policySchema'].forEach(function (id) { $(id).addEventListener('input', changeDraft); });
      $('policyScenarios').addEventListener('input', function () { simulated = ''; controls(); });
      $('policySince').addEventListener('change', function () { simulated = ''; clearReplay(); controls(); });
      $('policyReason').addEventListener('input', controls);
      $('approvalList').addEventListener('click', function (event) {
        var button = event.target.closest('[data-approval-decision]');
        if (button && !button.disabled) resolveRequest(button.getAttribute('data-approval-id'), button.getAttribute('data-approval-decision'));
      });
      controls();
    },
    show: function () { visible = true; controls(); if (authorized()) { if (!bundle) loadPolicy(); loadRequests(); loadPromptMode(); } },
    hide: function () { visible = false; }, authChanged: authChanged,
    events: function (shown) { evShown = shown; refreshEventsView(); },
    refresh: loadRequests, resolve: resolveRequest, validate: validatePolicy, simulate: simulatePolicy, deploy: deployPolicy
  };
})(window);
