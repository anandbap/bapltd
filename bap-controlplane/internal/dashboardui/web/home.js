// Home: what needs a person, whether the fleet is frozen, what was refused, what is covered, and the
// six steps as counts. A read that failed says so: it is never drawn as none or as fine.
(function (root) {
  'use strict';

  var calls = typeof module !== 'undefined' && module.exports ? require('./calls.js') : null;

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
    });
  }
  function unreadable(what) { return '<p class="notice">' + what + ' could not be read.</p>'; }

  // steps draws counts and what is missing. No step is marked passed: these are counts, not a verdict.
  function steps(report) {
    if (!report || !report.steps) return unreadable('The six steps');
    return (report.truncated ? '<p class="facts">"Recent" leaves out older events.</p>' : '') + report.steps.map(function (s) {
      var counts = (s.counts || []).map(function (c) {
        return '<li><b>' + (c.n === null || c.n === undefined ? 'not known' : esc(c.n)) + '</b> ' + esc(c.label) + '</li>';
      }).join('');
      var missing = (s.missing || []).map(function (m) { return '<li class="facts">' + esc(m) + '</li>'; }).join('');
      return '<div class="requirement"><strong>' + esc(s.number) + '. ' + esc(s.title) + '</strong><ul>' + counts + missing + '</ul></div>';
    }).join('');
  }

  function refusals(refused, audit) {
    var row = (calls || root.BapCalls).row;
    var out = !refused ? unreadable('Refusals') : refused.length ? refused.map(row).join('') : '<p>No recent refusals.</p>';
    if (!audit) return out + unreadable('Audit-mode calls');
    if (audit.length) out += '<h3>Ran in audit mode: not stopped</h3>' + audit.map(row).join('');
    return out;
  }

  function freeze(revocations, admin) {
    if (!revocations || typeof revocations.kill_switch !== 'boolean') return unreadable('The freeze state');
    if (revocations.kill_switch) {
      return '<p class="notice"><strong>All agents are frozen.</strong></p>' +
        (admin ? '<button type="button" data-unfreeze="1">Unfreeze all agents</button>' : '');
    }
    return '<p>No fleet freeze is on. Workstation and session freezes are separate.</p>' + (admin
      ? '<label>Type FREEZE to pause every agent <input id="freezeWord" autocomplete="off"></label> <button type="button" id="freezeGo" data-freeze="1" disabled>Freeze all agents</button>'
      : '');
  }

  function waiting(requests) {
    if (!requests) return unreadable('Pending approval requests');
    var n = (requests.escalations || []).filter(function (r) { return !r.status || String(r.status).toUpperCase() === 'PENDING'; }).length;
    return n ? '<p><a href="#access/approvals">' + n + ' request' + (n === 1 ? '' : 's') + ' waiting in the approval inbox</a></p>'
      : '<p>Nothing is waiting in the approval inbox.</p>';
  }

  function loadFreeze(shell) {
    var at = shell.epoch();
    var draw = function (data) { if (shell.epoch() === at) shell.$('homeFreeze').innerHTML = freeze(data, shell.role() === 'admin'); };
    return shell.getJSON('/api/v1/control/revocations').then(draw, function () { draw(null); });
  }

  function setFreeze(shell, enabled) {
    if (!enabled && !shell.confirm('Unfreeze all agents? Workstation and session freezes will remain in effect.')) return Promise.resolve();
    return shell.post('/api/v1/control/kill-switch', { enabled: enabled, reason: enabled ? 'Fleet freeze from console v4' : 'Fleet restored from console v4' })
      .catch(function (err) { shell.say((enabled ? 'The freeze did not go through: ' : 'Unfreeze failed: ') + err.message); })
      .then(function () { return loadFreeze(shell); });
  }

  // read gives null for a source that failed, after letting the shell see the failure.
  function read(shell, url) { return shell.getJSON(url).then(function (d) { return d; }, function () { return null; }); }

  function load(shell) {
    var at = shell.epoch(), admin = shell.role() === 'admin';
    var put = function (id, html) { if (shell.epoch() === at) shell.$(id).innerHTML = html; };
    return Promise.all([
      loadFreeze(shell),
      read(shell, '/api/v1/home').then(function (d) { put('homeSteps', steps(d)); }),
      Promise.all([read(shell, '/api/v1/calls?outcome=refused&limit=10'), read(shell, '/api/v1/calls?outcome=audit_only&limit=10')])
        .then(function (got) { put('homeRefusals', refusals(got[0] && got[0].calls, got[1] && got[1].calls)); }),
      !admin ? Promise.resolve(put('homeWaiting', '<p>Approvals are visible to administrators only.</p>'))
        : read(shell, '/api/v1/escalation/requests').then(function (d) { put('homeWaiting', waiting(d)); }),
      Promise.all([read(shell, '/api/v1/sessions'), read(shell, '/api/activity/live')]).then(function (got) {
        if (!got[0] || !got[1]) return put('homeCoverage', unreadable('Coverage'));
        var sessions = root.BapSessions, list = sessions.merge(got[0], got[1], Date.parse(got[0].server_time) || 0);
        put('homeCoverage', sessions.coverage(list, admin));
      })
    ]);
  }

  function mount(shell) {
    shell.$('homeFreeze').addEventListener('input', function (e) {
      if (e.target.id === 'freezeWord') shell.$('freezeGo').disabled = e.target.value.trim().toUpperCase() !== 'FREEZE';
    });
    shell.$('homeFreeze').addEventListener('click', function (e) {
      var b = e.target.closest('button');
      if (!b || b.disabled) return;
      if (b.dataset.freeze) setFreeze(shell, true);
      else if (b.dataset.unfreeze) setFreeze(shell, false);
    });
    shell.$('homeRefusals').addEventListener('click', function (e) {
      var row = e.target.closest('[data-call]');
      if (row) shell.openCall(row.dataset.call);
    });
    shell.$('homeCoverage').addEventListener('click', function (e) {
      var b = e.target.closest('button');
      if (!b) return;
      if (b.dataset.histSession) root.BapSessions.openHistory(shell, b.dataset.histSession);
      else if (b.dataset.sessionStop) root.BapSessions.stop(shell, b.dataset.sessionStop).then(function () { load(shell); });
    });
    shell.register('home', {
      show: function () { load(shell); },
      reset: function () { ['homeWaiting', 'homeFreeze', 'homeRefusals', 'homeCoverage', 'homeSteps'].forEach(function (id) { shell.$(id).innerHTML = ''; }); }
    });
  }

  var api = { steps: steps, refusals: refusals, freeze: freeze, waiting: waiting, setFreeze: setFreeze, mount: mount };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.BapHome = api;
})(this);
