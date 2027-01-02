// Renders one call as a list row and as the panel that answers the six questions about it.
// Every value comes from the control plane's records and is escaped; a missing one is said to be missing.
(function (root) {
  'use strict';

  var OUTCOMES = {
    allowed: 'Allowed', refused: 'Refused', granted_unused: 'Granted, not used', approval_pending: 'Waiting for approval',
    audit_only: 'Ran in audit mode', failed: 'Failed', unclassified: 'Not evaluated'
  };
  var TONE = { allowed: 'ok', refused: 'bad', failed: 'bad', approval_pending: 'warn', audit_only: 'warn' };

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
    });
  }
  function outcomeText(outcome) { return OUTCOMES[outcome] || OUTCOMES.unclassified; }
  function badge(outcome) { return '<span class="badge ' + (TONE[outcome] || '') + '">' + esc(outcomeText(outcome)) + '</span>'; }
  function when(time) {
    var d = new Date(time);
    return isNaN(d) ? String(time || '') : d.toLocaleString();
  }

  function row(c) {
    var agent = c.agent || c.instance_id || (c.session_id ? 'session ' + c.session_id : 'unknown');
    return '<button type="button" class="call" data-call="' + esc(c.id) + '">' +
      '<span class="when">' + esc(when(c.time)) + '</span>' +
      '<span class="agent">' + esc(agent) + '</span>' +
      '<span class="what">' + esc(c.action) + (c.resource ? ' <code>' + esc(c.resource) + '</code>' : '') + '</span>' +
      (c.uses > 1 ? '<span class="uses">×' + esc(c.uses) + '</span>' : '') + badge(c.outcome) + '</button>';
  }

  // part joins the facts that are present and says so when none are.
  function part(facts, missing) {
    var shown = facts.filter(Boolean).map(esc);
    return shown.length ? shown.join(' · ') : '<em>' + missing + '</em>';
  }
  function labelled(label, value) { return value ? label + ' ' + value : ''; }
  var TIERS = { enterprise: 'Enterprise identity', local: 'Local identity' };

  function panel(d) {
    var call = d.call || {}, who = d.who || {}, behalf = d.on_behalf_of || {}, allowed = d.allowed || {};
    var by = d.authorized_by || {}, did = d.did || {}, ev = d.evidence || {};
    var chain = behalf.chain || [];
    var revoke = (ev.revoke || []).map(function (what) {
      var label = what === 'grant' ? 'Revoke grant' : 'Revoke agent';
      var target = what === 'grant' ? allowed.grant_id || call.grant_id : who.instance;
      return '<button type="button" class="revoke" data-revoke="' + esc(what) + '" data-target="' + esc(target) + '">' + label + '</button>';
    }).join(' ');
    var rows = [
      ['Who acted', part(who.identity === 'instance'
        ? [who.definition, labelled('instance', who.instance), TIERS[who.identity_tier], labelled('assurance:', who.assurance)]
        : [who.identity, who.instance], 'unknown') + (who.enrolled_to ? ' · machine enrolled to ' + esc(who.enrolled_to) : '')],
      ['On behalf of', part([behalf.person || 'person unknown', chain.length > 1 ? 'delegated ' + chain.join(' → ') : ''], 'unknown')],
      ['Allowed to', part([[allowed.action, allowed.resource].filter(Boolean).join(' '),
        labelled('policy', allowed.policy_version), labelled('expires', allowed.expires),
        allowed.max_uses ? 'uses: ' + allowed.max_uses : ''], 'nothing')],
      ['Authorized by', part([labelled('policy:', by.policy || 'unknown'), by.rule || 'rule: none',
        labelled('approver:', by.approver || 'nobody')], 'unknown')],
      ['Did', part([did.requested, outcomeText(did.decision),
        did.resource_status ? "the resource's answer: " + did.resource_status : "the resource's answer: none seen",
        call.uses > 1 ? 'grant used ' + call.uses + ' times; the worst answer is shown' : '',
        call.reason, call.replays_refused ? 'refused replays: ' + call.replays_refused : ''], 'unknown')],
      ['Prove / stop', part(['log chain: ' + (ev.log_chain || 'not checked'), 'resource log: ' + (ev.resource_log || 'not checked'),
        'SIEM: ' + (ev.siem || 'not connected'), labelled('grant revoked by', call.revoked_by)], 'not checked') + (revoke ? '<div class="stop">' + revoke + '</div>' : '')],
      ['Prompt', call.session_id
        ? '<em>hidden</em> <button type="button" class="reveal" data-reveal="' + esc(call.session_id) + '">Reveal</button><div class="revealed"></div>'
        : '<em>none recorded for this call</em>']
    ];
    var events = (d.events || []).map(function (e) {
      return '<li>' + esc([when(e.timestamp), e.source, e.decision, e.full_command].filter(Boolean).join(' · ')) + '</li>';
    }).join('');
    return '<h2>' + esc(call.action) + (call.resource ? ' ' + esc(call.resource) : '') + ' ' + badge(call.outcome) + '</h2>' +
      '<dl>' + rows.map(function (r) { return '<dt>' + r[0] + '</dt><dd>' + r[1] + '</dd>'; }).join('') + '</dl>' +
      '<details><summary>Recorded events (' + (d.events || []).length + ')</summary><ul>' + events + '</ul></details>';
  }

  var api = { row: row, panel: panel, outcomeText: outcomeText };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.BapCalls = api;
})(this);
