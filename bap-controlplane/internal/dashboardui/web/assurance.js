// Renders the Security Assurance report: each requirement, what was checked, and the evidence.
// Only the control plane's states are shown; a state this page does not know is not a pass.
(function (root) {
  'use strict';

  var STATES = {
    missing: 'Missing', not_covered: 'Not covered', failing: 'Failing', not_verified: 'In source, not verified',
    verified: 'Verified on this deployment', test_passed: 'Passed in a test', partly_verified: 'Partly verified',
    partly_tested: 'Partly passed in a test'
  };
  var CHECKS = {
    verified: 'Passed here', test_passed: 'Passed in a test', failed: 'Failed', unconfirmed: 'Not confirmed by the log',
    stale: 'Out of date (another release)', not_run: 'Not run', not_covered: 'No check'
  };
  var TONE = { verified: 'ok', failing: 'bad', failed: 'bad', unconfirmed: 'bad', missing: 'bad',
    partly_verified: 'warn', partly_tested: 'warn', test_passed: 'warn', stale: 'warn' };

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
    });
  }
  function stateText(state) { return STATES[state] || 'Not verified'; }
  function badge(state, text) { return '<span class="badge ' + (TONE[state] || '') + '">' + esc(text) + '</span>'; }
  function when(time) {
    var d = new Date(time);
    return isNaN(d) ? String(time || '') : d.toLocaleString();
  }

  function check(c) {
    var facts = [c.time ? when(c.time) : '', c.release ? 'release ' + c.release : '', c.rig,
      c.ms ? 'measured by the script: ' + c.ms + ' ms' : ''].filter(Boolean);
    var open = (c.evidence || []).filter(function (e) { return e.grant_id; }).map(function (e) {
      return '<button type="button" data-call="g-' + esc(e.grant_id) + '">Open call</button>';
    }).join(' ');
    return '<li>' + badge(c.state, CHECKS[c.state] || 'Not verified') + ' <strong>' + esc(c.title) + '</strong>' +
      (c.gap || c.detail ? '<div>' + esc(c.gap || c.detail) + '</div>' : '') +
      (c.expect === 'report' && (c.state === 'verified' || c.state === 'test_passed')
        ? '<div class="facts">Reported by the script; the log cannot confirm it.</div>' : '') +
      (facts.length ? '<div class="facts">' + facts.map(esc).join(' · ') + '</div>' : '') + open + '</li>';
  }

  function page(report) {
    var requirements = report.requirements || [], runs = report.runs || [], counts = {};
    requirements.forEach(function (r) { counts[stateText(r.state)] = (counts[stateText(r.state)] || 0) + 1; });
    var summary = Object.keys(counts).map(function (word) { return counts[word] + ' ' + word.toLowerCase(); }).join(' · ');
    var latest = runs.length
      ? '<details><summary>Latest verification runs (' + runs.length + ')</summary><ul>' + runs.map(function (r) {
        return '<li>' + esc([when(r.time), r.script, r.passed + ' of ' + r.total + ' passed', 'release ' + r.release, r.rig, 'recorded by ' + r.by].join(' · ')) + '</li>';
      }).join('') + '</ul></details>'
      : '<p class="notice">No verification run has been recorded. Run scripts/scorecard_demo.py.</p>';
    return (report.log_chain === 'intact' ? '' : '<p class="notice">The log chain is broken: nothing here can be verified.</p>') +
      '<p>' + esc(summary) + '</p><p class="facts">This release: ' + esc(report.release) + ' · log chain: ' + esc(report.log_chain) + '</p>' + latest +
      requirements.map(function (r) {
        return '<details class="requirement"><summary><strong>' + esc(r.id) + '</strong> ' + esc(r.title) + ' ' + badge(r.state, stateText(r.state)) +
          '</summary><ul>' + (r.checks || []).map(check).join('') + '</ul></details>';
      }).join('');
  }

  var api = { page: page, stateText: stateText };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.BapAssurance = api;
})(this);
