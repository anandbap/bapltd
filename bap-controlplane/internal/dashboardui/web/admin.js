(function (root) {
  'use strict';
  var deps, visible = false, epoch = 0, bundle = null, validated = '', simulated = '', busy = false;
  var requests = [], deciding = new Set();
  var recommendations = [], recDeciding = new Set(), recLoad = 0;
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
    ['policyValidate','policySimulate','policyReload','approvalsRefresh','recommendationsRefresh'].forEach(function (id) { $(id).disabled = !allow || busy; });
    $('policyDeploy').disabled = !allow || busy || !bundle || validated !== draftKey() || simulated !== draftKey() || !$('policyReason').value.trim();
    promptControls();
    permControls();
    grantControls();
    dangerControls();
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
    showMessage('grStatus', !grantRules.enforce ? 'Not enforced: grants follow the workstation registration only.' :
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
  var dangerData = null, dangerBusy = false;
  function dangerControls() {
    var off = !authorized() || dangerBusy;
    if (!$('dzAsset')) return;
    var on = dangerEntry(), ready = !off && !!$('dzAsset').value && !!$('dzOption').value;
    ['dzAsset', 'dzOption', 'dzHours', 'dzReason', 'dzAccept'].forEach(function (id) { $(id).disabled = off; });
    $('dzOn').disabled = !ready || !$('dzAccept').checked;
    $('dzOff').disabled = !ready || !on;
  }
  function dangerOnFor(asset) { return (dangerData && dangerData.danger.on && dangerData.danger.on[asset]) || {}; }
  function dangerEntry() { return dangerOnFor($('dzAsset').value)[$('dzOption').value]; }
  function dangerMachines(data) {
    var seen = {}, out = [];
    Object.keys(data.enrolled_assets || {}).forEach(function (k) { var a = data.enrolled_assets[k]; if (a && !seen[a]) { seen[a] = 1; out.push(a); } });
    return out.sort();
  }
  function renderDanger(data) {
    if (!data || !data.danger || !$('dzAsset')) return;
    dangerData = data;
    var d = data.danger, machines = dangerMachines(data), sel = $('dzAsset'), keep = sel.value, opt = $('dzOption'), keepOpt = opt.value || 'audit-mode';
    // People know a machine by the name it registered with, not by its hardware id: show both.
    var enrolled = data.enrolled_assets || {};
    sel.innerHTML = machines.map(function (a) {
      var names = Object.keys(enrolled).filter(function (k) { return enrolled[k] === a; }).join(', ');
      return '<option value="' + esc(a) + '">' + esc(names + ' · machine id ' + a) + '</option>';
    }).join('');
    if (machines.indexOf(keep) >= 0) sel.value = keep;
    var options = d.options || [];
    opt.innerHTML = options.map(function (o) { return '<option value="' + esc(o.id) + '">' + esc(o.title) + '</option>'; }).join('');
    if (options.some(function (o) { return o.id === keepOpt; })) opt.value = keepOpt;
    showDanger();
    showMessage('dzStatus', d.problem ? 'Nothing can be switched on: ' + d.problem + '.' : 'Grants are issued for ' + (d.issuer || '?') + ' and last at most 2 hours each, renewed while the switch is on.');
  }
  // What the chosen option costs, and everything already on for the chosen machine.
  function showDanger() {
    if (!dangerData) return;
    var d = dangerData.danger, options = d.options || [], on = dangerOnFor($('dzAsset').value);
    var title = function (id) { var o = options.filter(function (x) { return x.id === id; })[0]; return o ? o.title : id; };
    var chosen = options.filter(function (o) { return o.id === $('dzOption').value; })[0];
    var active = Object.keys(on).map(function (id) {
      return '<b style="color:#cf222e">ON until ' + esc(on[id].until) + ': ' + esc(title(id)) + '</b> · ' + esc(on[id].reason);
    });
    $('dzInfo').innerHTML = !dangerMachines(dangerData).length ? '<p>No enrolled machines yet.</p>' :
      (chosen ? '<p>' + esc(chosen.consequence) + '</p>' : '') + '<p>' + (active.join('<br>') || 'Nothing is switched on for this machine.') + '</p>';
    dangerControls();
  }
  // A new machine starts from the defaults; the risk box never carries over to a new choice.
  function onDangerMachine() { $('dzHours').value = '1'; $('dzReason').value = 'Development testing'; onDangerOption(); }
  function onDangerOption() { $('dzAccept').checked = false; showDanger(); }
  function saveDanger(body) {
    if (!authorized() || dangerBusy) return Promise.resolve();
    var run = epoch;
    dangerBusy = true; dangerControls(); showMessage('dzStatus', 'Saving...');
    return post('/api/v1/admin/policy/settings', {danger: body}).then(function (data) {
      if (run !== epoch) return;
      if (!data || !data.danger) throw new Error((data && (data.error || data.message)) || 'the control plane did not confirm the change');
      $('dzAccept').checked = false;
      renderDanger(data);
      showMessage('dzStatus', $('dzStatus').textContent + ' Saved; the machine picks it up at its next sync.');
    }).catch(function (err) { if (run === epoch) { renderDanger(dangerData); showMessage('dzStatus', 'Not saved: ' + err.message); } })
      .finally(function () { if (run === epoch) { dangerBusy = false; dangerControls(); } });
  }
  function switchDanger(enable) {
    var asset = $('dzAsset').value, option = $('dzOption').value;
    if (!asset || !option) return Promise.resolve();
    if (!enable) return saveDanger({asset_id: asset, option: option, enabled: false});
    if (!$('dzAccept').checked) return Promise.resolve();
    var hours = parseFloat($('dzHours').value), reason = $('dzReason').value.trim();
    if (!(hours > 0 && hours <= 24)) { showMessage('dzStatus', 'Not saved: choose up to 24 hours.'); return Promise.resolve(); }
    if (!reason) { showMessage('dzStatus', 'Not saved: say why.'); return Promise.resolve(); }
    // The API wants the machine id repeated; ticking the box is the confirmation here.
    return saveDanger({asset_id: asset, option: option, enabled: true, hours: hours, reason: reason, confirm: asset});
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
        renderPermissions(data);
        renderExceptions(data);
        renderSensitive(data);
        renderDanger(data);
        loadSuggestions();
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
  var permData = null, permBusy = false;
  var TIER_LABEL = {allow: 'Allow', approve: 'Needs approval', deny: 'Deny'};
  function permControls() {
    var allow = authorized() && !permBusy;
    ['permList', 'permPresets', 'permSuggestions'].forEach(function (id) {
      var box = $(id);
      if (!box || !box.querySelectorAll) return;
      Array.prototype.forEach.call(box.querySelectorAll('select,button'), function (el) { el.disabled = !allow; });
    });
  }
  function renderPermissions(data) {
    if (!data || !data.permission_catalog || !$('permList')) return;
    permData = data;
    var tiers = data.permission_tiers || {};
    $('permList').innerHTML = data.permission_catalog.map(function (t) {
      var current = tiers[t.id] || t.default;
      return '<div class="perm-row" style="display:flex;gap:12px;align-items:center;justify-content:space-between;margin:8px 0">' +
        '<span><b>' + esc(t.label) + '</b> <span class="chip">' + esc(t.risk) + ' risk</span><br><small>' + esc(t.description) + '</small></span>' +
        '<select data-perm-id="' + esc(t.id) + '" aria-label="' + esc(t.label) + '">' +
        ['allow', 'approve', 'deny'].map(function (v) { return '<option value="' + v + '"' + (v === current ? ' selected' : '') + '>' + TIER_LABEL[v] + (v === t.default ? ' (default)' : '') + '</option>'; }).join('') +
        '</select></div>';
    }).join('');
    $('permPresets').innerHTML = (data.permission_presets || []).map(function (p) {
      return '<button class="btn" data-perm-preset="' + esc(p.id) + '" title="' + esc(p.description) + '">' + esc(p.label) + '</button>';
    }).join('') + '<button class="btn" data-perm-reset="1" title="Every switch back to its default">Reset to defaults</button>';
    showMessage('permStatus', 'Policy version ' + esc(data.version) + '. Changes reach machines on their next sync.');
    permControls();
  }
  function savePermission(body, confirmText) {
    if (!authorized() || permBusy) return Promise.resolve();
    if (confirmText && !root.confirm(confirmText)) { renderPermissions(permData); return Promise.resolve(); }
    var run = epoch;
    permBusy = true; permControls(); showMessage('permStatus', 'Saving...');
    return post('/api/v1/admin/policy/settings', body).then(function (data) {
      if (run !== epoch) return;
      if (!data || !data.permission_tiers) throw new Error((data && (data.error || data.message)) || 'the control plane did not confirm the change');
      renderPermissions(data);
      showMessage('permStatus', $('permStatus').textContent + ' Saved.');
    }).catch(function (err) { if (run === epoch) { renderPermissions(permData); showMessage('permStatus', 'Not saved: ' + err.message); } })
      .finally(function () { if (run === epoch) { permBusy = false; permControls(); } });
  }
  var peBusy = false;
  function peControls() {
    var allow = authorized() && !peBusy;
    $('peAdd').disabled = !allow;
    Array.prototype.forEach.call($('peList').querySelectorAll ? $('peList').querySelectorAll('button') : [], function (el) { el.disabled = !allow; });
  }
  function renderExceptions(data) {
    if (!data || !$('peList')) return;
    var list = data.program_exceptions || [];
    $('peList').innerHTML = list.map(function (e) {
      var ended = new Date(e.expires_at) <= new Date();
      return '<div style="display:flex;gap:12px;align-items:center;justify-content:space-between;margin:8px 0">' +
        '<span><b>' + esc(e.id) + '</b> <code>' + esc([e.program].concat(e.args || []).join(' ')) + '</code>' + (ended ? ' <span class="chip">ended</span>' : '') +
        '<br><small>' + esc(e.reason) + ' · owner ' + esc(e.owner) + ' · ends ' + esc(e.expires_at.slice(0, 10)) + ' · SHA-256 ' + esc(e.sha256) + '</small></span>' +
        '<button class="btn" data-pe-remove="' + esc(e.id) + '">Remove</button></div>';
    }).join('');
    showMessage('peStatus', list.length ? list.length + ' exception(s).' : 'No exceptions.');
    peControls();
  }
  function saveException(body) {
    if (!authorized() || peBusy) return Promise.resolve();
    var run = epoch;
    peBusy = true; peControls(); showMessage('peStatus', 'Saving...');
    return post('/api/v1/admin/policy/settings', {program_exception: body}).then(function (data) {
      if (run !== epoch) return;
      if (!data || !data.program_exceptions) throw new Error((data && (data.error || data.message)) || 'the control plane did not confirm the change');
      renderExceptions(data);
      if (body.add) ['peId', 'peProgram', 'peSha', 'peArgs', 'peReason'].forEach(function (id) { $(id).value = ''; });
    }).catch(function (err) { if (run === epoch) showMessage('peStatus', 'Not saved: ' + err.message); })
      .finally(function () { if (run === epoch) { peBusy = false; peControls(); } });
  }
  function addException() {
    var days = Number($('peDays').value);
    if (!(days >= 1 && days <= 365)) { showMessage('peStatus', 'Not saved: days must be from 1 to 365.'); return Promise.resolve(); }
    var add = {id: $('peId').value.trim(), program: $('peProgram').value.trim(), sha256: $('peSha').value.trim(),
      args: $('peArgs').value.split(/\s+/).filter(Boolean), owner: $('peOwner').value.trim(), reason: $('peReason').value.trim(),
      expires_at: new Date(Date.now() + days * 86400000).toISOString()};
    if (!root.confirm('Let "' + add.program + '" run without approval on every machine for ' + days + ' days?')) return Promise.resolve();
    return saveException({add: add});
  }
  function onExceptionClick(event) {
    var b = event.target && event.target.closest ? event.target.closest('button') : event.target;
    var id = b && b.getAttribute && b.getAttribute('data-pe-remove');
    if (!id || !root.confirm('Remove the exception "' + id + '"?')) return Promise.resolve();
    return saveException({remove: id});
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
  var sugKinds = {loosen: 'Prompts keep coming', review: 'High risk: review', tighten: 'Review: possible misuse'};
  function renderSuggestions(data) {
    var box = $('permSuggestions');
    if (!box) return;
    var list = (data && data.suggestions) || [];
    box.innerHTML = list.map(function (s) {
      return '<article class="panel"><h3>' + esc(s.label) + ' <span class="chip">' + esc(sugKinds[s.kind] || s.kind) + '</span> <span class="chip">' + esc(s.risk) + ' risk</span></h3>' +
        '<p>' + esc(s.reason) + '</p>' +
        (s.would_stop_prompting ? '<p><small>Replay: would have removed ' + esc(s.would_stop_prompting) + ' prompt(s) in ' + esc(data.window_days) + ' days.</small></p>' : '') +
        (s.caution ? '<p><small>Caution: ' + esc(s.caution) + '</small></p>' : '') +
        '<div class="btns"><button class="btn" data-perm-apply="' + esc(s.toggle) + '" data-perm-tier="' + esc(s.suggest) + '">Set to ' + esc(TIER_LABEL[s.suggest] || s.suggest) + '</button></div></article>';
    }).join('');
    showMessage('permSuggestStatus', list.length ? list.length + ' suggestion(s) from ' + esc(data.events_read) + ' events.' : 'No suggestions: nothing is costing repeated approvals and no allowed switch looks risky (' + esc((data && data.events_read) || 0) + ' events read).');
    permControls();
  }
  function loadSuggestions() {
    if (!authorized() || !$('permSuggestions')) return Promise.resolve();
    var run = epoch;
    showMessage('permSuggestStatus', 'Loading...');
    return deps.getJSON('/api/v1/admin/policy/suggestions?days=7').then(function (data) {
      if (run === epoch && authorized()) renderSuggestions(data);
    }).catch(function (err) { if (run === epoch) showMessage('permSuggestStatus', 'Could not load suggestions: ' + err.message); });
  }
  function onSuggestClick(event) {
    var b = event.target && event.target.closest ? event.target.closest('button') : event.target;
    var id = b && b.getAttribute && b.getAttribute('data-perm-apply');
    if (!id || !permData) return Promise.resolve();
    var tier = b.getAttribute('data-perm-tier');
    var t = permData.permission_catalog.filter(function (x) { return x.id === id; })[0];
    var loosening = t && tier === 'allow' && t.default !== 'allow';
    return savePermission({permission_tier: {id: id, tier: tier}},
      loosening ? 'Allow "' + t.label + '" without approval for every machine in the fleet? (' + t.description + ')' : '').then(loadSuggestions);
  }
  function onPermChange(event) {
    var sel = event.target, id = sel && sel.getAttribute && sel.getAttribute('data-perm-id');
    if (!id || !permData) return Promise.resolve();
    var t = permData.permission_catalog.filter(function (x) { return x.id === id; })[0];
    var loosening = t && sel.value === 'allow' && t.default !== 'allow';
    return savePermission({permission_tier: {id: id, tier: sel.value}},
      loosening ? 'Allow "' + t.label + '" without approval for every machine in the fleet? (' + t.description + ')' : '');
  }
  function onPermClick(event) {
    var b = event.target && event.target.closest ? event.target.closest('button') : event.target;
    if (!b || !b.getAttribute) return Promise.resolve();
    var preset = b.getAttribute('data-perm-preset');
    if (preset) return savePermission({permission_preset: preset}, 'Apply the "' + preset + '" preset to every machine in the fleet? It replaces the current switches.');
    if (b.getAttribute('data-perm-reset')) return savePermission({permission_reset: true}, 'Reset every switch to its default for the whole fleet?');
    return Promise.resolve();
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
  function renderRecommendations() {
    $('recommendationList').innerHTML = recommendations.map(function (r) {
      var id = String(r.id || ''), pending = r.status === 'pending', approved = r.status === 'approved';
      var buttons = pending ? ['approve','reject'] : approved ? ['revoke'] : [];
      return '<article class="panel"><h3>' + esc(r.action) + ' <span class="chip">' + esc(r.status) + '</span></h3>' +
        '<dl><dt>Machine / asset</dt><dd>' + esc(r.instance_id) + ' / ' + esc(r.asset_id) + '</dd>' +
        '<dt>Scope</dt><dd>Workspace only, this machine only; relaxes the grant requirement. Policy invariants remain enforced.</dd>' +
        '<dt>Example (untrusted workstation report)</dt><dd>' + esc(r.command_hint) + '</dd>' +
        '<dt>Justification (untrusted)</dt><dd>' + esc(r.justification) + '</dd>' +
        '<dt>Reported occurrences</dt><dd>' + esc(r.occurrences) + '</dd>' +
        '<dt>Decision</dt><dd>' + esc(r.decided_by || '') + ' ' + esc(r.decision_note || '') + '</dd></dl>' +
        '<div class="btns">' + buttons.map(function (action) {
          return '<button class="btn" data-rec-id="' + esc(id) + '" data-rec-action="' + action + '"' +
            (recDeciding.has(id) ? ' disabled' : '') + '>' + esc(action) + '</button>';
        }).join('') + '</div></article>';
    }).join('');
  }
  function loadRecommendations() {
    if (!authorized()) return Promise.resolve();
    var run = epoch, serial = ++recLoad;
    showMessage('recommendationsStatus', 'Loading recommendations…');
    return deps.getJSON('/api/v1/admin/policy/recommendations').then(function (data) {
      if (run !== epoch || serial !== recLoad || !authorized()) return;
      recommendations = data.recommendations || []; renderRecommendations();
      showMessage('recommendationsStatus', recommendations.length + ' recommendations. Decisions apply after signed policy sync. Shared admin authentication does not identify an individual reviewer.');
    }).catch(function (err) { if (run === epoch && serial === recLoad) showMessage('recommendationsStatus', 'Could not load recommendations: ' + err.message); });
  }
  function decideRecommendation(id, action) {
    if (!authorized() || recDeciding.has(id) || ['approve','reject','revoke'].indexOf(action) < 0) return Promise.resolve();
    var rec = recommendations.find(function (r) { return r.id === id; });
    if (!rec || (action === 'revoke' ? rec.status !== 'approved' : rec.status !== 'pending')) return Promise.resolve();
    if (!root.confirm(action + ' ' + rec.action + ' for machine ' + rec.asset_id + '?')) return Promise.resolve();
    var run = epoch;
    recDeciding.add(id); renderRecommendations();
    var request = action === 'revoke' ? deps.apiFetch('/api/v1/admin/policy/approvals?asset_id=' + encodeURIComponent(rec.asset_id) + '&action=' + encodeURIComponent(rec.action), {method:'DELETE'}).then(function (r) { return r.json(); }) :
      post('/api/v1/admin/policy/recommendations/' + encodeURIComponent(id) + '/' + action, {note:$('recommendationNote').value.trim()});
    return request.then(function (data) {
      if (run !== epoch || !authorized()) return;
      if (action !== 'revoke' && (data.id !== id || data.status !== (action === 'approve' ? 'approved' : 'rejected'))) throw new Error('Server did not confirm the decision.');
      if (action === 'revoke' && (!data.approved_effects || (data.approved_effects[rec.asset_id] || []).indexOf(rec.action) >= 0)) throw new Error('Server did not confirm revocation.');
      return loadRecommendations().then(function () {
        if (run !== epoch || !authorized()) return;
        showMessage('recommendationsStatus', 'Server recorded ' + action + ' for ' + id + '. Verify signed sync on the workstation.');
        if (deps.onDecision) deps.onDecision();
      });
    }).catch(function (err) { if (run === epoch) showMessage('recommendationsStatus', 'Decision not confirmed: ' + err.message + '. Refresh before retrying.'); })
      .finally(function () { if (run === epoch) { recDeciding.delete(id); renderRecommendations(); } });
  }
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
    permData = null; permBusy = false; if ($('permList')) { $('permList').innerHTML = ''; $('permPresets').innerHTML = ''; showMessage('permStatus', 'Not loaded.'); }
    grantRules = null; grantBusy = false; if ($('grList')) { $('grList').innerHTML = ''; $('grEnforce').checked = false; showMessage('grStatus', 'Not loaded.'); }
    dangerData = null; dangerBusy = false; if ($('dzAsset')) { $('dzInfo').innerHTML = ''; $('dzAsset').innerHTML = ''; $('dzOption').innerHTML = ''; $('dzAccept').checked = false; showMessage('dzStatus', 'Not loaded.'); }
    refreshEventsView();
    peBusy = false; if ($('peList')) { $('peList').innerHTML = ''; showMessage('peStatus', 'Not loaded.'); }
    spBusy = false; if ($('spList')) { $('spList').innerHTML = ''; showMessage('spStatus', 'Not loaded.'); }
    if ($('permSuggestions')) { $('permSuggestions').innerHTML = ''; showMessage('permSuggestStatus', 'Not loaded.'); }
    recommendations = []; recDeciding.clear(); recLoad++;
    $('recommendationList').innerHTML = ''; $('recommendationNote').value = ''; showMessage('recommendationsStatus', 'No recommendations loaded.');
    ['policyDraft','policySchema','policyReason','approvalReviewer'].forEach(function (id) { $(id).value = ''; });
    $('approvalList').innerHTML = ''; showMessage('policyVersion', 'Current policy not loaded.'); showMessage('policyResult', ''); clearReplay();
    showMessage('approvalsStatus', 'No requests loaded.'); controls();
    if (visible && authorized()) { loadPolicy(); loadRequests(); loadRecommendations(); loadPromptMode(); }
  }
  root.BAPAdmin = {
    init: function (options) {
      deps = options;
      $('adminUnlock').addEventListener('click', deps.requireAdminLogin);
      $('policyReload').addEventListener('click', loadPolicy);
      $('promptSave').addEventListener('click', savePromptMode);
      if ($('permList')) $('permList').addEventListener('change', onPermChange);
      if ($('permPresets')) $('permPresets').addEventListener('click', onPermClick);
      if ($('permSuggestRefresh')) $('permSuggestRefresh').addEventListener('click', loadSuggestions);
      if ($('permSuggestions')) $('permSuggestions').addEventListener('click', onSuggestClick);
      if ($('peList')) { $('peAdd').addEventListener('click', addException); $('peList').addEventListener('click', onExceptionClick); }
      if ($('spList')) { $('spAdd').addEventListener('click', addSensitive); $('spList').addEventListener('click', onSensitiveClick); }
      if ($('waSave')) $('waSave').addEventListener('click', saveWriteApproval);
      if ($('grList')) { $('grEnforce').addEventListener('change', onGrantEnforce); $('grAdd').addEventListener('click', addGrantRule); $('grList').addEventListener('click', onGrantRemove); }
      if ($('dzAsset')) {
        $('dzAsset').addEventListener('change', onDangerMachine);
        $('dzOption').addEventListener('change', onDangerOption);
        $('dzAccept').addEventListener('change', dangerControls);
        $('dzOn').addEventListener('click', function () { return switchDanger(true); });
        $('dzOff').addEventListener('click', function () { return switchDanger(false); });
      }
      if ($('evRows')) {
        $('evUnlock').addEventListener('click', deps.requireAdminLogin);
        $('evKind').addEventListener('change', renderEvents);
        $('evSearch').addEventListener('input', renderEvents);
      }
      promptRadios().forEach(function (r) { r.addEventListener('change', promptControls); });
      $('approvalsRefresh').addEventListener('click', loadRequests);
      $('recommendationsRefresh').addEventListener('click', loadRecommendations);
      $('recommendationList').addEventListener('click', function (event) {
        var button = event.target.closest('[data-rec-action]');
        if (button && !button.disabled) decideRecommendation(button.getAttribute('data-rec-id'), button.getAttribute('data-rec-action'));
      });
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
    show: function () { visible = true; controls(); if (authorized()) { if (!bundle) loadPolicy(); loadRequests(); loadRecommendations(); loadPromptMode(); } },
    hide: function () { visible = false; }, authChanged: authChanged,
    events: function (shown) { evShown = shown; refreshEventsView(); },
    refresh: loadRequests, resolve: resolveRequest, validate: validatePolicy, simulate: simulatePolicy, deploy: deployPolicy,
    refreshRecommendations: loadRecommendations, decideRecommendation: decideRecommendation
  };
})(window);
