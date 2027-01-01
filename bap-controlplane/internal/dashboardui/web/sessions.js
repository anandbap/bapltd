// Agent sessions, one session's history, the fleet review and the recorded risky actions.
// Every value from the control plane is escaped; what a record cannot tell is said.
(function (root) {
  'use strict';

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
    });
  }
  function utc(t) { return esc(String(t || '').replace('T', ' ').slice(0, 19)); }
  function table(heads, rows) {
    return '<table class="hist"><thead><tr>' + heads.map(function (h) { return '<th>' + esc(h) + '</th>'; }).join('') +
      '</tr></thead><tbody>' + rows.join('') + '</tbody></table>';
  }
  function hidden(id) { return String(id).indexOf('[Protected') === 0; }
  function simulated(e) { return e.simulated === true || /^sess-v3-/.test(e.session_id || e.agent_id || ''); }
  function appName(app) {
    return app === 'claude-code' ? 'Claude Code' : app === 'antigravity' ? 'Google Antigravity' : app === 'copilot' ? 'GitHub Copilot' : app;
  }

  // merge joins the session store with the activity feed. The store owns each session's state: activity
  // can be older and never reopens a session. An observed process that a managed session holds is
  // shown as that one.
  function merge(sessions, live, now) {
    var nowMs = now || Date.now(), map = {}, sim = 0;
    var list = (sessions && (sessions.sessions || (Array.isArray(sessions) ? sessions : []))) || [];
    var feed = (live && (Array.isArray(live) ? live : live.agents || live.activities)) || [];

    list.forEach(function (s, i) {
      if (simulated(s) || !s.session_id) return;
      var app = s.app_id || 'claude-code';
      map[hidden(s.session_id) ? 'prot-' + app + '-s' + i : s.session_id] = {
        session_id: s.session_id, client_pid: s.client_pid || 0, reconciled_to: s.reconciled_to || '', app_id: app,
        agent_name: s.agent_name || appName(app), hostname: s.hostname || '', user: s.user_email || s.user_id || '',
        status: (s.status || 'active').toLowerCase(), close_reason: s.close_reason || '',
        reporting_layers: s.reporting_layers || [], defense_layers: s.defense_layers || [],
        hooks_disabled: s.hooks_disabled === true, degraded_reason: s.degraded_reason || '', containment: s.containment || '',
        enforcement_tier: s.enforcement_tier || '', strict: s.strict_tool_enforcement === true,
        prompt_available: !!(s.user_prompt || (s.intent && s.intent.user_prompt)),
        prompt_capture_disabled: !!(s.intent && s.intent.prompt_hash && s.intent.prompt_captured === false && !s.user_prompt),
        t: Date.parse(s.last_active_at || s.started_at) || 0
      };
    });

    feed.forEach(function (a, i) {
      if (simulated(a)) { sim++; return; }
      var sid = a.session_id, app = a.application || a.app_id || 'claude-code';
      var key = sid && hidden(sid) ? 'prot-' + app + '-a' + i : sid;
      if (!key) return;
      var t = Date.parse(a.timestamp) || 0, host = a.runtime_id || a.hostname || '', user = a.user_id || a.user || a.operator || '';
      var status = (a.action_status || '').toLowerCase();
      var closed = /^(completed|closed|ended|terminated)$/.test(status);
      if (map[key]) {
        if (!map[key].hostname) map[key].hostname = host;
        if (!map[key].user) map[key].user = user;
        return;
      }
      map[key] = {
        session_id: sid, client_pid: 0, reconciled_to: '', app_id: app, agent_name: a.agent_type || appName(app), hostname: host, user: user,
        status: /^(offline|revoked|quarantined)$/.test(status) ? status : closed ? 'closed' : 'active',
        close_reason: closed ? (a.action || 'Exited') : '', reporting_layers: [], defense_layers: [], t: t
      };
    });

    var all = Object.keys(map).map(function (k) { return map[k]; });
    var processOf = function (s) { return (s.hostname || 'default').toLowerCase() + '::' + s.client_pid; };
    var managed = {};
    all.forEach(function (s) {
      if (s.client_pid > 0 && String(s.session_id).indexOf('observed-') !== 0 && s.status !== 'revoked') managed[processOf(s)] = s;
    });
    all.forEach(function (s) {
      var match = s.client_pid > 0 && String(s.session_id).indexOf('observed-') === 0 && managed[processOf(s)];
      if (match) { s.status = 'reconciled'; s.reconciled_to = match.session_id; }
      // Recent reporting is all "live" means.
      s.isLive = s.status === 'active' && s.t > 0 && nowMs - s.t <= 45000;
    });
    all.sort(function (x, y) { return x.isLive !== y.isLive ? (x.isLive ? -1 : 1) : y.t - x.t; });
    all.simulated = sim;
    return all;
  }

  // describe says what one session's evidence shows.
  function describe(s) {
    var layers = s.reporting_layers || [];
    var evidence = layers.some(function (l) { return /^(broker|mcp|shim|hook)$/.test(l); });
    var stopped = s.status === 'revoked' || s.status === 'closed';
    var reason = String(s.close_reason || '');
    // "Stopped" is kept for an administrator's action; a session that simply finished is "Ended".
    var byAdmin = s.status === 'revoked' || /by administrator|cascading revocation/i.test(reason);
    var word = byAdmin ? 'Stopped' : 'Ended';
    var unmonitored = s.hooks_disabled === true || layers.indexOf('unmonitored') !== -1;
    var found = evidence ? 'Evidence received' : layers.indexOf('discovery') !== -1 ? 'Discovered' : 'Coverage unknown';
    var out = { stopped: stopped, word: word, protect: found, pc: evidence ? 'g' : 'off', report: 'Offline', rc: 'off', means: '' };
    if (s.status === 'reconciled' || s.reconciled_to) {
      out.protect = 'Matched with bapedge'; out.pc = 'g'; out.report = 'Reconciled'; out.rc = 'g'; out.reconciled = true;
      out.means = 'Process ID ' + (s.client_pid || '') + ' matched with bapedge session ' + (s.reconciled_to || s.session_id) + '.';
    } else if (stopped) {
      out.protect = evidence ? 'Governed' : word; out.report = word;
      out.means = byAdmin ? (reason ? 'Session ' + reason + '.' : 'Session stopped by administrator.')
        : reason === 'idle_timeout' ? 'Session ended after going idle.' : reason ? 'Session ended (' + reason + ').' : 'Session ended.';
    } else if (String(s.session_id).indexOf('observed-') === 0 && layers.indexOf('broker') !== -1) {
      out.protect = 'Matched with bapedge'; out.pc = 'g'; out.report = s.isLive ? 'Live' : 'Matched (idle)'; out.rc = 'g';
      out.means = 'Process ID ' + (s.client_pid || '') + ' matched with the bapedge broker.';
    } else if (s.isLive) {
      var strict = s.enforcement_tier === 'tier_2_strict' || s.strict === true;
      out.report = unmonitored ? 'Live (unmonitored)' : strict ? 'Live (strict tier 2)' : 'Live';
      out.rc = unmonitored ? 'a' : 'g';
      var degraded = {
        hooks_disabled: 'Hooks are disabled for this session. ',
        hooks_unapproved_or_disabled: 'Hooks are not reporting while lower layers are, so hooks may be unapproved or disabled. ',
        no_evidence_above_discovery: 'Only process discovery was seen; no tool evidence has been received. '
      }[s.degraded_reason] || '';
      var prompt = s.prompt_available ? 'Prompt text reported.' : s.prompt_capture_disabled ? 'Prompt capture disabled by policy.' : 'Prompt text not reported.';
      out.means = (layers.length ? 'Reported layers: ' + layers.join(', ') + '. ' : 'Reporting coverage has not been confirmed. ') + degraded +
        (unmonitored ? 'Session running with tool hooks disabled. ' : strict ? 'Tier 2 strict tool enforcement. ' : 'Tier 1 standard governance. ') + prompt;
    } else {
      out.report = unmonitored ? 'Offline (unmonitored)' : 'Offline';
      out.means = 'Session ended or timed out.' + (reason ? ' ' + reason + '.' : '');
    }
    return out;
  }

  function coverage(list, admin) {
    if (!list.length) return '<p>No agent sessions have reported.</p>';
    var layers = root.BapDefenseLive;
    var rows = list.map(function (s) {
      var d = describe(s), known = !hidden(s.session_id);
      var action = '';
      if (admin && known) {
        action = d.stopped ? esc(d.word) : d.reconciled ? 'Reconciled'
          : '<button type="button" class="btn" data-session-stop="' + esc(s.session_id) + '"' + (s.isLive ? '' : ' disabled title="Session is offline"') + '>Stop session</button>';
      }
      return '<tr><td><strong>' + esc(s.agent_name) + '</strong>' + (s.containment === 'none' ? ' <span class="pill a">Degraded: not contained</span>' : '') +
        '<div class="facts">Session <code>' + esc(s.session_id) + '</code> · workstation ' + esc(s.hostname || 'unknown') + (s.user ? ' · user ' + esc(s.user) : '') +
        (s.t ? ' · last event ' + esc(new Date(s.t).toISOString().slice(11, 16)) + ' UTC' : '') + '</div>' +
        (layers ? layers.render(s.defense_layers || []) : '') +
        (known ? '<button type="button" class="link" data-hist-session="' + esc(s.session_id) + '">History</button>' : '') + '</td>' +
        '<td><span class="pill ' + d.pc + '">' + esc(d.protect) + '</span></td><td><span class="pill ' + d.rc + '">' + esc(d.report) + '</span></td>' +
        '<td>' + esc(d.means) + '</td><td>' + action + '</td></tr>';
    });
    return '<table class="cov"><thead><tr><th>Agent session</th><th>Protection</th><th>Status</th><th>What it means</th><th></th></tr></thead><tbody>' +
      rows.join('') + '</tbody></table>';
  }

  var FILTERS = [['all', 'All'], ['prevented', 'Prevented'], ['pending', 'Held or flagged'], ['approved', 'Approved'], ['allowed', 'Allowed'], ['danger', 'Danger zone'], ['text', 'Prompts and replies']];
  function matches(e, f) {
    if (f === 'prevented') return e.outcome === 'prevented';
    if (f === 'pending') return e.outcome === 'pending' || e.outcome === 'audit_only';
    if (f === 'approved') return e.bap === 'approved';
    if (f === 'allowed') return e.outcome === 'allowed' && e.kind === 'action';
    if (f === 'danger') return !!e.danger;
    if (f === 'text') return e.kind === 'prompt' || e.kind === 'response';
    return e.kind !== 'internal';
  }
  function chip(tone, text, title) { return '<span class="hist-chip ' + tone + '"' + (title ? ' title="' + title + '"' : '') + '>' + text + '</span>'; }
  function result(e) {
    if (e.outcome === 'prevented') return chip('bad', 'Blocked');
    if (e.outcome === 'pending') return chip('warn', 'Held');
    if (e.outcome === 'audit_only') return chip('warn', 'Flagged', 'Audit mode: policy would have refused this; it ran');
    if (e.bap === 'approved') return chip('ok', 'Approved');
    if (e.outcome === 'observed') return chip('', esc(e.kind));
    return chip('ok', 'Allowed');
  }

  function history(t, filter) {
    var s = t.summary || {};
    var meta = [t.source, t.user, t.status, t.started ? 'from ' + String(t.started).replace('T', ' ').slice(0, 19) + ' UTC' : '',
      t.ended ? 'to ' + String(t.ended).replace('T', ' ').slice(0, 19) + ' UTC' : '',
      (t.reporting_layers || []).length ? 'layers: ' + t.reporting_layers.join(', ') : ''].filter(Boolean).join(' · ');
    var chips = [['ok', s.allowed, 'allowed'], ['bad', s.prevented, 'prevented'], ['warn', s.held, 'held for approval'], ['warn', s.audit_only, 'flagged (audit mode)'],
      ['ok', s.approved, 'approved'], ['', s.approved_by_human, 'by a human'], ['', s.approved_by_session, 'by session approval'], ['', s.approved_by_remembered_rule, 'by remembered rule'],
      ['bad', s.danger_zone, 'danger zone'], ['bad', s.failed, 'failed'], ['', s.prompts, 'prompts'], ['', s.bap_stepped_in, 'times BAP stepped in']];
    var out = '<p class="facts">' + esc(meta) + '</p><div class="chips">' +
      chips.map(function (c) { return chip(c[0], '<b>' + esc(c[1] || 0) + '</b> ' + esc(c[2])); }).join('') +
      chip('', 'policy wanted: ' + esc(s.policy_allow || 0) + ' allow / ' + esc(s.policy_approval_required || 0) + ' approval / ' + esc(s.policy_deny || 0) + ' deny') +
      '</div><div class="chips" role="group" aria-label="Filter the timeline">' + FILTERS.map(function (f) {
        return '<button type="button" class="hist-chip' + (filter === f[0] ? ' on' : '') + '" data-hist-filter="' + f[0] + '">' + f[1] + '</button>';
      }).join('') + '</div>';
    var rows = (t.entries || []).filter(function (e) { return matches(e, filter); }).map(function (e) {
      var what = e.text ? '<i>' + esc(e.text) + '</i>' : '<code>' + esc(e.attempted) + '</code>' + ((e.kind === 'prompt' || e.kind === 'response') && !e.captured ? ' <small>(text not captured)</small>' : '');
      var who = e.approval ? 'by ' + esc(e.approval === 'session' ? 'session pattern' : String(e.approval).replace(/_/g, ' ')) : '';
      var why = (who ? who + (e.grant_id ? ' · grant ' + esc(e.grant_id) : '') + '<br>' : e.grant_id ? 'grant ' + esc(e.grant_id) + '<br>' : '') +
        (e.approval_detail ? '<small>' + esc(e.approval_detail) + '</small><br>' : '') + esc(e.reason || '') + (e.failed ? ' failed (exit ' + esc(e.exit_code) + ')' : '');
      return '<tr><td>' + esc(e.seq) + '</td><td>' + esc(String(e.time).replace('T', ' ').slice(11, 19)) + '</td><td>' + esc(e.layer || '') + '</td><td>' + what +
        (e.danger ? ' <span class="hist-chip bad">danger zone</span>' : '') + '</td><td>' + esc(String(e.policy_decision || '').replace(/_/g, ' ')) +
        (e.policy_derived ? ' <small>(inferred)</small>' : '') + '</td><td>' + result(e) + '</td><td>' + why + '</td></tr>';
    });
    out += rows.length ? table(['#', 'Time (UTC)', 'Layer', 'Attempted', 'Policy wanted', 'Result', 'Approval / reason'], rows) : '<p>Nothing in this view.</p>';
    var gaps = (t.gaps || []).slice();
    if (t.prompt_capture === 'withheld') gaps.push('prompt text is withheld from this view');
    return out + (gaps.length ? '<div class="facts"><b>What this record cannot tell you</b><ul>' + gaps.map(function (g) { return '<li>' + esc(g) + '</li>'; }).join('') + '</ul></div>' : '');
  }

  var SOURCES = [['policy', 'Policy allowed it, no one needed'], ['manual_human', 'A person approved that request'], ['session_pattern', 'Session pattern (a person approved a pattern for the session)'], ['remembered_rule', 'Remembered rule'], ['auto_approve_window', 'Auto-approve window']];
  function review(r) {
    var t = r.totals || {}, out = [];
    out.push('<div class="chips">' + chip('', '<b>' + esc(t.events || 0) + '</b> actions') + chip('ok', '<b>' + esc(t.allowed || 0) + '</b> allowed') + chip('bad', '<b>' + esc(t.blocked || 0) + '</b> blocked') +
      chip('', '<b>' + esc(t.real_sessions || 0) + '</b> real sessions') + chip('', '<b>' + esc(t.fixture_sessions || 0) + '</b> test sessions (excluded)') +
      chip(r.truncated ? 'warn' : '', esc(r.events_read || 0) + ' events read' + (r.truncated ? ' (cut short by the limit)' : '')) + '</div>');
    var by = r.allowed_by_authorisation || {};
    var auth = SOURCES.filter(function (s) { return by[s[0]]; }).map(function (s) { return '<tr><td>' + s[1] + '</td><td>' + esc(by[s[0]]) + '</td></tr>'; });
    out.push('<h3>How allowed actions were authorised</h3>' + (auth.length ? table(['Authorised by', 'Actions'], auth) : '<p>No allowed actions in this window.</p>'));
    var rules = (r.rules_that_approved || []).map(function (u) { return '<tr><td>' + esc(String(u.source).replace(/_/g, ' ')) + '</td><td>' + esc(u.detail) + '</td><td>' + esc(u.uses) + '</td><td>' + utc(u.last) + '</td></tr>'; });
    if (rules.length) out.push('<h3>Rules and windows that approved actions, and who made them</h3>' + table(['Kind', 'Rule and who approved it', 'Uses', 'Last used (UTC)'], rules));
    var ev = (r.approval_events || []).map(function (e) { return '<tr><td>' + utc(e.time) + '</td><td>' + esc(String(e.kind).replace(/_/g, ' ')) + '</td><td>' + esc(e.detail) + '</td></tr>'; });
    out.push('<h3>Approval decisions and auto-approve windows (who, when)</h3>' + (ev.length ? table(['Time (UTC)', 'What', 'Detail'], ev) : '<p>None recorded in this window.</p>'));
    var why = r.refusals_by_reason || {}, wk = Object.keys(why).sort();
    if (wk.length) out.push('<h3>Refusals by cause</h3>' + table(['Cause', 'Refusals'], wk.map(function (k) { return '<tr><td>' + esc(k.replace(/_/g, ' ')) + '</td><td>' + esc(why[k]) + '</td></tr>'; })));
    var lay = r.events_by_reporting_layer || {}, lk = Object.keys(lay).sort();
    if (lk.length) out.push('<h3>Where actions were seen</h3>' + table(['Reporting layer', 'Actions'], lk.map(function (k) { return '<tr><td>' + esc(k || '(unlabeled)') + '</td><td>' + esc(lay[k]) + '</td></tr>'; })));
    if ((r.went_well || []).length) out.push('<h3>What went well</h3><ul>' + r.went_well.map(function (l) { return '<li>' + esc(l) + '</li>'; }).join('') + '</ul>');
    var findings = (r.findings || []).map(function (f) { return '<tr><td>' + chip(f.severity === 'warn' ? 'warn' : '', esc(f.severity)) + '</td><td>' + esc(String(f.kind).replace(/_/g, ' ')) + (f.session_id ? '<br><small>' + esc(String(f.session_id).slice(0, 12)) + '</small>' : '') + '</td><td>' + esc(f.detail) + (f.suggest ? '<br><small>→ ' + esc(f.suggest) + '</small>' : '') + '</td></tr>'; });
    out.push('<h3>Suspected misses and mistakes (' + findings.length + ')</h3>' + (findings.length ? table(['Severity', 'Kind', 'Evidence and next step'], findings) : '<p>None found in this window. See the limits below.</p>'));
    var sessions = (r.sessions || []).filter(function (s) { return !s.fixture; }).slice(0, 50).map(function (s) {
      return '<tr><td><button type="button" class="link" data-hist-session="' + esc(s.session_id) + '">' + esc(String(s.session_id).slice(0, 12)) + '</button></td><td>' + esc(s.source || '') + '</td><td>' + esc(s.events) + '</td><td>' + esc(s.allowed) + '</td><td>' + esc(s.blocked) + '</td><td>' + esc((s.reporting_layers || []).join(', ')) + '</td><td>' + utc(s.last) + '</td></tr>';
    });
    if (sessions.length) out.push('<h3>Sessions</h3>' + table(['Session', 'Agent', 'Actions', 'Allowed', 'Blocked', 'Seen by', 'Last (UTC)'], sessions));
    out.push('<div class="facts"><b>What this review cannot see</b><ul>' + (r.limits || []).map(function (l) { return '<li>' + esc(l) + '</li>'; }).join('') + '</ul></div>');
    return out.join('');
  }

  function risky(events) {
    if (!events.length) return '<p>No risky actions in the retained audit log.</p>';
    return table(['Time (UTC)', 'Who', 'Action', 'Result', 'Reason', 'Ledger hash'], events.map(function (e) {
      // Audit mode lets a violation run: it was flagged, not stopped.
      var flagged = /audit_permitted|shadow/i.test(e.decision || '');
      var sid = e.session_id && !hidden(e.session_id) ? e.session_id : '';
      return '<tr><td>' + utc(e.timestamp) + '</td><td>' + esc(e.user_email || e.user_id || e.source || 'Governed agent') +
        (sid ? '<br><button type="button" class="link" data-hist-session="' + esc(sid) + '">History</button>' : '') + '</td><td><code>' +
        esc(e.full_command || e.executable || 'Recorded action') + '</code></td><td>' + (flagged ? chip('warn', 'Flagged') : chip('bad', 'Blocked')) +
        '</td><td>' + esc(e.reason || 'No reason recorded') + '</td><td><small>' + esc(e.event_hash || 'Not available') + '</small></td></tr>';
    }));
  }

  // ---- the page ----
  var shown = '', opened = null, filter = 'all', riskyRows = [], riskySnapshot = null;

  // paint runs a read and draws it only if the person is still where they asked from.
  function paint(shell, into, what, read, draw) {
    var at = shell.epoch();
    return read().then(function (data) {
      if (shell.epoch() !== at) return;
      shell.$(into).innerHTML = draw(data);
    }).catch(function (err) {
      if (shell.epoch() !== at) return;
      shell.$(into).innerHTML = '<p>' + esc(what) + ' could not be read: ' + esc(err.message) + '</p>';
    });
  }

  function loadSessions(shell) {
    return paint(shell, 'sessionsList', 'Sessions', function () {
      return Promise.all([shell.getJSON('/api/v1/sessions'), shell.getJSON('/api/activity/live')]);
    }, function (got) {
      var list = merge(got[0], got[1], Date.parse(got[0].server_time) || 0);
      return '<p class="facts">Sessions are listed from received evidence. Live status confirms recent reporting; it does not prove that every action is intercepted.' +
        (list.simulated ? ' ' + list.simulated + ' simulated demo events are hidden.' : '') + '</p>' + coverage(list, shell.role() === 'admin');
    });
  }

  function loadReview(shell) {
    shell.$('reviewBody').innerHTML = '<p>Reading the ledger…</p>';
    return paint(shell, 'reviewBody', 'The review', function () {
      return shell.getJSON('/api/v1/admin/history/review?since=' + encodeURIComponent(shell.$('reviewSince').value || '24h'));
    }, review);
  }

  function loadRisky(shell, offset) {
    if (!offset) { riskyRows = []; riskySnapshot = null; }
    var url = '/api/v1/audit/risky-events?limit=100&offset=' + (offset || 0) + (riskySnapshot !== null ? '&snapshot=' + riskySnapshot : '');
    return paint(shell, 'riskyBody', 'Risky actions', function () { return shell.getJSON(url); }, function (res) {
      riskySnapshot = res.snapshot;
      riskyRows = riskyRows.concat(res.events || []);
      return '<p>' + riskyRows.length + ' of ' + esc(res.total) + '</p>' + risky(riskyRows) +
        (res.has_more ? '<button type="button" class="btn" data-risky-more="' + esc(res.next_offset) + '">Load more risky actions</button>' : '');
    });
  }

  function openHistory(shell, sessionId) {
    var at = shell.epoch();
    shown = sessionId; opened = null; filter = 'all';
    shell.$('histTitle').textContent = 'Session ' + sessionId;
    shell.$('histRevealed').textContent = '';
    shell.$('histBody').innerHTML = '<p>Loading the complete history…</p>';
    var dialog = shell.$('histDialog');
    if (!dialog.open) dialog.showModal();
    return shell.getJSON('/api/v1/sessions/history?session_id=' + encodeURIComponent(sessionId)).then(function (t) {
      if (shell.epoch() !== at || shown !== sessionId) return;
      opened = t;
      shell.$('histBody').innerHTML = history(t, filter);
    }).catch(function (err) {
      if (shell.epoch() !== at || shown !== sessionId) return;
      shell.$('histBody').innerHTML = '<p>The history could not be read: ' + esc(err.message) + '</p>';
    });
  }

  function reveal(shell) {
    var at = shell.epoch(), sessionId = shown;
    return shell.post('/api/v1/prompts/reveal', { session_id: sessionId }).then(function (data) {
      if (shell.epoch() !== at || shown !== sessionId) return;
      shell.$('histRevealed').textContent = data.items.map(function (i) { return i.kind + ': ' + i.text; }).join('\n\n') || 'No prompt text was captured.';
    }).catch(function (err) { if (shell.epoch() === at && shown === sessionId) shell.$('histRevealed').textContent = err.message; });
  }

  function stop(shell, sessionId) {
    if (!shell.confirm('Stop session ' + sessionId + '? This will immediately terminate the session; once stopped, it cannot be resumed.')) return Promise.resolve();
    return shell.post('/api/v1/control/agent/kill', { target: sessionId, action: 'stop', scope: 'session' })
      .catch(function (err) { shell.say('Session not stopped: ' + err.message); })
      .then(function () { return loadSessions(shell); });
  }

  function mount(shell) {
    function onClick(e) {
      var b = e.target.closest('button');
      if (!b) return;
      if (b.dataset.histSession) openHistory(shell, b.dataset.histSession);
      else if (b.dataset.sessionStop) stop(shell, b.dataset.sessionStop);
      else if (b.dataset.riskyMore) loadRisky(shell, Number(b.dataset.riskyMore));
    }
    function clear() {
      shown = ''; opened = null; riskyRows = [];
      ['sessionsList', 'reviewBody', 'riskyBody', 'histBody'].forEach(function (id) { shell.$(id).innerHTML = ''; });
      shell.$('histRevealed').textContent = '';
      if (shell.$('histDialog').open) shell.$('histDialog').close();
    }
    ['sessionsList', 'reviewBody', 'riskyBody'].forEach(function (id) { shell.$(id).addEventListener('click', onClick); });
    shell.$('histBody').addEventListener('click', function (e) {
      var b = e.target.closest('[data-hist-filter]');
      if (!b || !opened) return;
      filter = b.dataset.histFilter;
      shell.$('histBody').innerHTML = history(opened, filter);
    });
    shell.$('histClose').addEventListener('click', function () { shell.$('histDialog').close(); });
    shell.$('histReveal').addEventListener('click', function () { reveal(shell); });
    shell.$('reviewForm').addEventListener('submit', function (e) { e.preventDefault(); loadReview(shell); });
    shell.register('activity/sessions', { show: function () { loadSessions(shell); }, reset: clear });
    shell.register('activity/review', { show: function () { loadReview(shell); }, reset: clear });
    shell.register('activity/events', { show: function () { loadRisky(shell, 0); }, reset: clear });
  }

  var api = { merge: merge, coverage: coverage, history: history, review: review, risky: risky, stop: stop, openHistory: openHistory, loadRisky: loadRisky, mount: mount };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.BapSessions = api;
})(this);
