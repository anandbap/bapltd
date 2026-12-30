// Enrolled workstations, and whether each one's record has reached the control plane.
(function (root) {
  'use strict';

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
    });
  }
  function utc(t) { return t ? esc(String(t).replace('T', ' ').slice(0, 19)) : '-'; }

  var FRESH = 15 * 60 * 1000;
  function lastSeen(a) { return a.last_heartbeat_at || a.enrolled_at || a.created_at; }
  function state(a, now) {
    if ((a.status || '').toLowerCase() === 'quarantined') return 'frozen';
    if (a.is_online === true) return 'online';
    if (a.is_online == null && lastSeen(a) && (now || Date.now()) - Date.parse(lastSeen(a)) < FRESH) return 'online';
    return 'offline';
  }

  // rows draws the registry. options: filter all|online|offline|frozen, search, admin, now.
  function rows(agents, options) {
    var list = (agents || []).filter(function (a) { return (a.status || '').toLowerCase() !== 'deregistered'; });
    var counts = { online: 0, offline: 0, frozen: 0 };
    list.forEach(function (a) { counts[state(a, options.now)]++; });
    var summary = '<p>' + list.length + ' enrolled · ' + counts.online + ' online · ' + counts.offline + ' offline · ' + counts.frozen + ' frozen</p>';
    var q = String(options.search || '').toLowerCase().trim();
    var found = list.filter(function (a) {
      if (options.filter && options.filter !== 'all' && state(a, options.now) !== options.filter) return false;
      return !q || [a.agent_id, a.spiffe_id, a.agent_name, a.owner_email, a.user_email, a.hostname, a.app_id, a.idp_provider, a.department, a.os, a.arch,
        (a.subagents || []).join(' ')].join(' ').toLowerCase().indexOf(q) !== -1;
    });
    if (!found.length) return summary + '<p>' + (q ? 'No workstations match the search.' : 'No registered workstations in this filter.') + '</p>';
    var body = found.map(function (a) {
      var s = state(a, options.now), email = a.user_email || a.owner_email || 'Local Workstation';
      var pill = s === 'frozen' ? ['r', 'Frozen'] : s === 'online' ? ['g', 'Online'] : ['a', 'Offline (idle)'];
      if (a.recovery_only && (a.status || 'active').toLowerCase() === 'active') pill = ['a', 'Reporting recovered'];
      var actions = '';
      if (options.admin) {
        var change = s === 'frozen' ? ['unfreeze', 'Unfreeze'] : ['freeze', 'Freeze'];
        actions = '<button type="button" class="btn" data-action="' + change[0] + '" data-target="' + esc(a.agent_id) + '">' + change[1] + '</button> ' +
          '<button type="button" class="btn" data-action="deregister" data-target="' + esc(a.agent_id) + '">Deregister</button>';
      }
      return '<tr><td><strong>' + esc(a.hostname || 'workstation') + (a.ip_address ? ' (' + esc(a.ip_address) + ')' : '') + '</strong><div class="facts">' +
        esc(a.agent_id) + (a.spiffe_id ? ' · ' + esc(a.spiffe_id) : '') + '</div>' +
        (a.instance_id && options.admin ? '<button type="button" class="link" data-discovery-instance="' + esc(a.instance_id) + '">View discovery</button>' : '') + '</td>' +
        '<td>' + esc([a.os, a.arch].filter(Boolean).join('/') || 'unknown') + '<div class="facts">' + esc(a.app_id || '') + '</div></td>' +
        '<td>' + esc(a.agent_name || email) + '<div class="facts">' + esc(email) + (a.department ? ' · ' + esc(a.department) : '') + '</div></td>' +
        '<td>' + esc(a.idp_provider || a.auth_mode || 'otc') + '</td><td>' + esc((a.subagents || []).join(', ') || 'none reported') + '</td>' +
        '<td><span class="pill ' + pill[0] + '">' + pill[1] + '</span>' + (a.recovery_only ? '<div class="facts">Re-enroll for new execution grants</div>' : '') + '</td>' +
        '<td>' + utc(lastSeen(a)) + '</td><td>' + actions + '</td></tr>';
    }).join('');
    return summary + '<table class="cov"><thead><tr><th>Workstation</th><th>OS</th><th>Identity</th><th>Provider</th><th>AI sessions</th><th>Status</th><th>Last seen (UTC)</th><th></th></tr></thead><tbody>' +
      body + '</tbody></table>';
  }

  var SYNC = { in_sync: ['g', 'In sync'], backlog: ['a', 'Holds unsent events'], sweep_requested: ['a', 'Sweep requested'], not_checking_in: ['r', 'Not checking in'] };
  function sync(report, admin) {
    var list = (report && report.workstations) || [];
    if (!list.length) return '<p>No workstation has checked in since the control plane started. Workstations running a current bapedge check in within a minute.</p>';
    return '<table class="hist"><thead><tr><th>Workstation</th><th>State</th><th>Last event received (UTC)</th><th>Last check-in (UTC)</th><th>Unsent</th><th>Last sweep</th><th></th></tr></thead><tbody>' +
      list.map(function (r) {
        var label = SYNC[r.status] || ['off', r.status];
        var sweep = r.last_sweep_at ? utc(r.last_sweep_at) + '<br><small>' + esc(r.last_sweep_sent) + ' sent, ' + esc(r.last_sweep_remaining) + ' left' +
          (r.last_sweep_why ? ' · ' + (r.last_sweep_why === 'requested' ? 'you asked' : 'noticed backlog') : '') + (r.last_sweep_error ? '<br>' + esc(r.last_sweep_error) : '') + '</small>' : '-';
        var unsent = esc(r.unsent) + (r.refused ? '<br><small>' + esc(r.refused) + ' refused by the control plane</small>' : '') + (r.oldest_unsent ? '<br><small>oldest ' + utc(r.oldest_unsent) + '</small>' : '');
        return '<tr><td>' + esc(r.instance_id) + (r.version ? '<br><small>bapedge ' + esc(r.version) + '</small>' : '') + '</td><td><span class="pill ' + label[0] + '">' + esc(label[1]) + '</span>' +
          (r.requested_at ? '<br><small>asked ' + utc(r.requested_at) + '</small>' : '') + '</td><td>' + utc(r.last_event_at) + '</td><td>' + utc(r.last_hello_at) + '</td><td>' + unsent + '</td><td>' + sweep + '</td><td>' +
          (admin ? '<button type="button" class="btn" data-sync-instance="' + esc(r.instance_id) + '"' + (r.status === 'sweep_requested' ? ' disabled' : '') + '>Request sync</button>' : '') + '</td></tr>';
      }).join('') + '</tbody></table>';
  }

  // ---- the page ----
  var agents = [];
  function options(shell) {
    return { filter: shell.$('machineFilter').value || 'all', search: shell.$('machineSearch').value, admin: shell.role() === 'admin' };
  }
  function draw(shell) { shell.$('machineRows').innerHTML = rows(agents, options(shell)); }

  function load(shell) {
    var at = shell.epoch();
    var list = shell.getJSON('/api/v1/agents').then(function (data) {
      if (shell.epoch() !== at) return;
      agents = data.agents || [];
      draw(shell);
    }).catch(function (err) {
      if (shell.epoch() !== at) return;
      agents = [];
      shell.$('machineRows').innerHTML = '<p>Machines could not be read: ' + esc(err.message) + '</p>';
    });
    var state = shell.getJSON('/api/v1/admin/sync/status').then(function (report) {
      if (shell.epoch() === at) shell.$('syncBody').innerHTML = sync(report, shell.role() === 'admin');
    }).catch(function (err) {
      if (shell.epoch() === at) shell.$('syncBody').innerHTML = '<p>Sync state could not be read: ' + esc(err.message) + '</p>';
    });
    return Promise.all([list, state]);
  }

  var CHANGES = {
    freeze: ['/api/v1/control/quarantine', function (t) { return 'Freeze workstation ' + t + '? Shell execution on this machine will be temporarily suspended.'; },
      { action: 'freeze', reason: 'Frozen from console v4' }],
    unfreeze: ['/api/v1/control/quarantine', function (t) { return 'Unfreeze (Restore) workstation ' + t + '? Active policy enforcement will be resumed.'; },
      { action: 'unfreeze', reason: 'Restored from console v4' }],
    deregister: ['/api/v1/agents/deregister', function (t) { return 'Permanently deregister workstation ' + t + '? This will invalidate session tokens and trigger local logout in bapedge.'; },
      { reason: 'Deregistered from console v4' }]
  };
  function act(shell, action, target) {
    var change = CHANGES[action];
    if (!change || !shell.confirm(change[1](target))) return Promise.resolve();
    var body = { target: target };
    Object.keys(change[2]).forEach(function (k) { body[k] = change[2][k]; });
    return shell.post(change[0], body)
      .catch(function (err) { shell.say('Not done: ' + err.message); })
      .then(function () { return load(shell); });
  }

  function requestSync(shell, payload) {
    var at = shell.epoch();
    return shell.post('/api/v1/admin/sync/request', payload).then(function (d) {
      if (shell.epoch() !== at) return;
      shell.$('syncMsg').textContent = 'Asked ' + d.workstations + ' workstation(s). Each answers at its next check-in.';
      return load(shell);
    }).catch(function (err) { if (shell.epoch() === at) shell.$('syncMsg').textContent = 'The request failed: ' + err.message; });
  }

  function mount(shell) {
    shell.$('machineRows').addEventListener('click', function (e) {
      var b = e.target.closest('button');
      if (!b) return;
      if (b.dataset.discoveryInstance) shell.discover(b.dataset.discoveryInstance);
      else if (b.dataset.action) act(shell, b.dataset.action, b.dataset.target);
    });
    shell.$('machineFilter').addEventListener('change', function () { draw(shell); });
    shell.$('machineSearch').addEventListener('input', function () { draw(shell); });
    shell.$('syncAll').addEventListener('click', function () { requestSync(shell, { all: true }); });
    shell.$('syncBody').addEventListener('click', function (e) {
      var b = e.target.closest('[data-sync-instance]');
      if (b) requestSync(shell, { instance_id: b.dataset.syncInstance });
    });
    shell.register('agents/machines', {
      show: function () { load(shell); },
      reset: function () { agents = []; ['machineRows', 'syncBody'].forEach(function (id) { shell.$(id).innerHTML = ''; }); shell.$('syncMsg').textContent = ''; }
    });
  }

  var api = { state: state, rows: rows, sync: sync, act: act, mount: mount };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.BapMachines = api;
})(this);
