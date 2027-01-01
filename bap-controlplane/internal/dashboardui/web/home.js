// Home: what needs a person, what is stopped, what is not covered, what was refused, and the six
// steps as counts. A read that failed says so: it is never drawn as none or as fine.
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

  function item(x) {
    return '<li><a href="' + esc(x.link) + '">' + esc(x.title) + '</a>' +
      (x.when ? ' <span class="facts">' + esc(new Date(x.when).toLocaleString()) + '</span>' : '') + '</li>';
  }

  // list draws a {count, items} answer. quiet is only said when everything was read and there is none.
  function list(data, what, quiet) {
    if (!data || !data.items) return unreadable(what);
    var more = data.count - data.items.length;
    return (data.problem ? '<p class="notice">' + esc(data.problem) + '</p>' : '') +
      (data.items.length ? '<ul>' + data.items.map(item).join('') + '</ul>' + (more > 0 ? '<p class="facts">And ' + more + ' more.</p>' : '')
        : data.problem ? '' : '<p>' + quiet + '</p>');
  }

  function needs(data) { return list(data, 'What needs you', 'Nothing needs you now.'); }
  function stopped(data) { return list(data, 'What is stopped', 'Nothing is stopped.'); }

  function notCovered(gaps) {
    if (!gaps) return unreadable('Coverage gaps');
    if (!gaps.length) return '<p>No known gaps.</p>';
    return '<ul>' + gaps.map(function (g) {
      return '<li><a href="' + esc(g.link) + '">' + esc(g.title) + '</a> <span class="facts">' + esc(g.why) + '</span></li>';
    }).join('') + '</ul>';
  }

  // read gives null for a source that failed, after letting the shell see the failure.
  function read(shell, url) { return shell.getJSON(url).then(function (d) { return d; }, function () { return null; }); }

  function load(shell) {
    var at = shell.epoch(), admin = shell.role() === 'admin';
    var put = function (id, html) { if (shell.epoch() === at) shell.$(id).innerHTML = html; };
    return Promise.all([
      read(shell, '/api/v1/home').then(function (d) {
        put('homeWaiting', needs(d && d.needs_me));
        put('homeStopped', stopped(d && d.stopped));
        put('homeNotCovered', notCovered(d && d.not_covered));
        put('homeSteps', steps(d));
      }),
      Promise.all([read(shell, '/api/v1/calls?outcome=refused&limit=10'), read(shell, '/api/v1/calls?outcome=audit_only&limit=10')])
        .then(function (got) { put('homeRefusals', refusals(got[0] && got[0].calls, got[1] && got[1].calls)); }),
      Promise.all([read(shell, '/api/v1/sessions'), read(shell, '/api/activity/live')]).then(function (got) {
        if (!got[0] || !got[1]) return put('homeCoverage', unreadable('Coverage'));
        var sessions = root.BapSessions, list = sessions.merge(got[0], got[1], Date.parse(got[0].server_time) || 0);
        put('homeCoverage', sessions.coverage(list, admin));
      })
    ]);
  }

  function mount(shell) {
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
      reset: function () { ['homeWaiting', 'homeStopped', 'homeNotCovered', 'homeRefusals', 'homeCoverage', 'homeSteps'].forEach(function (id) { shell.$(id).innerHTML = ''; }); }
    });
  }

  var api = { steps: steps, refusals: refusals, needs: needs, stopped: stopped, notCovered: notCovered, mount: mount };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.BapHome = api;
})(this);
