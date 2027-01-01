// Tokens bound to agent sessions, task grants and exchange history. No token value is ever drawn:
// only the fields named here are printed.
(function (root) {
  'use strict';

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
    });
  }
  function utc(t) { return t ? esc(String(t).replace('T', ' ').slice(0, 19)) : '-'; }
  function table(heads, rows) {
    return '<table class="hist"><thead><tr>' + heads.map(function (h) { return '<th>' + h + '</th>'; }).join('') +
      '</tr></thead><tbody>' + rows.join('') + '</tbody></table>';
  }
  // section says "not reported" for a list the answer does not hold, which is not the same as empty.
  function section(title, list, empty, draw) {
    var body = !list ? '<p>not reported</p>' : !list.length ? '<p>' + empty + '</p>' : draw(list);
    return '<h3>' + title + '</h3>' + body;
  }

  var MODES = { automatic: 'Automatic (policy)', auto_approved: 'Auto-approved', dev_override: 'Developer override', manual: 'Manual (a person)' };
  var CLASSES = { single_use: 'Single-use', inspection: 'Multi-use: inspection', workspace_edit: 'Multi-use: workspace edit', multi_use: 'Multi-use (unclassified)' };

  // grantState never calls a bounded multi-use grant single-use.
  function grantState(g) {
    var max = Number(g.max_uses || 0), used = Number(g.uses_consumed || 0), st = String(g.status || '').toUpperCase();
    var uses = max ? used + '/' + max + ' used' : '';
    if (st === 'EXPIRED') return 'Expired';
    if (g.burned === true || st === 'USED') return max > 1 ? uses + ', burned' : '1x used, burned';
    return 'Active' + (max > 1 ? ', ' + uses : '');
  }

  function detail(g) {
    var rows = [['Session', g.session_id], ['Agent', g.agent || g.client_type], ['Person', g.user || g.human_user], ['Principal SVID', g.principal_svid],
      ['Allowed actions', (g.actions || g.allowed_actions || []).join(', ')], ['Allowed resources', (g.resources || g.allowed_resources || []).join(', ')],
      ['Requested actions', (g.requested_actions || []).join(', ')], ['Narrowing', g.narrowing_applied ? g.narrowing_reason || 'Policy restricted the scope' : ''],
      ['Approved via', g.delegation_type], ['Command', g.command || g.consumed_cmd], ['Command hash', g.command_hash], ['Receipt', g.receipt_id],
      ['Issued', g.issued_at], ['Expires', g.expires_at]];
    return '<details><summary>' + esc(g.grant_id) + '</summary><dl>' + rows.filter(function (r) { return r[1]; }).map(function (r) {
      return '<dt>' + r[0] + '</dt><dd>' + esc(r[1]) + '</dd>';
    }).join('') + '</dl></details>';
  }

  function page(data, now) {
    var tokens = data.active_tokens, exchanges = data.exchanges, grants = data.zsp_grants;
    var active = function (t) { return t.status === 'active' && Date.parse(t.expires_at) > now; };
    var denied = function (words) {
      return exchanges.filter(function (x) {
        var reason = String(x.decision_reason || '').toLowerCase();
        return x.status === 'DENIED' && words.some(function (w) { return reason.indexOf(w) !== -1; });
      }).length;
    };
    var counts = [['token exchanges', exchanges && exchanges.length], ['active tokens', tokens && tokens.filter(active).length],
      ['escalations refused', exchanges && denied(['escalation', 'scope'])], ['replays refused', exchanges && denied(['replay', 'burned'])]];
    var out = '<p>' + counts.map(function (c) {
      return '<span class="count"><b>' + (c[1] === undefined || c[1] === null ? 'not reported' : c[1]) + '</b> ' + c[0] + '</span>';
    }).join(' · ') + '</p>';

    out += section('Token bindings', tokens, 'No downstream tokens have been minted.', function (list) {
      return table(['Token', 'Provider', 'Session', 'Person', 'Scopes', 'State', 'Seconds left', 'Uses'], list.map(function (t) {
        var left = Math.max(0, Math.round((Date.parse(t.expires_at) - now) / 1000));
        var state = active(t) ? 'Active' : left === 0 ? 'Expired' : String(t.status).toUpperCase();
        return '<tr><td><code>' + esc(t.token_id) + '</code></td><td>' + esc(t.saas_provider) + '</td><td><code>' + esc(t.bound_session_id) + '</code></td><td>' +
          esc(t.bound_user_email || 'not reported') + '</td><td>' + esc((t.scopes || []).join(', ')) + '</td><td>' + esc(state) + '</td><td>' + (left || 0) +
          '</td><td>' + esc(t.use_count || 0) + (t.max_uses ? ' / ' + esc(t.max_uses) : '') + '</td></tr>';
      }));
    });
    out += section('Task grants', grants, 'No task grants have been recorded.', function (list) {
      return table(['Grant', 'Agent', 'Mode', 'Person', 'Actions', 'State', 'Command'], list.map(function (g) {
        return '<tr><td>' + detail(g) + '</td><td>' + esc(g.agent || 'not reported') + '</td><td>' + esc(MODES[g.mode || 'automatic'] || g.mode) +
          (g.grant_class ? '<br><small>' + esc(CLASSES[g.grant_class] || g.grant_class) + '</small>' : '') + '</td><td>' + esc(g.user || 'not reported') + '</td><td>' +
          esc((g.actions || []).join(', ')) + '</td><td>' + esc(grantState(g)) + '</td><td><code>' + esc(g.command || '-') + '</code>' +
          (g.receipt_id ? '<br><small>Receipt ' + esc(g.receipt_id) + '</small>' : '') + '</td></tr>';
      }));
    });
    out += section('Exchange history', exchanges, 'No token exchanges have been recorded.', function (list) {
      return table(['Exchange', 'Time (UTC)', 'Audience', 'Subject', 'Asked for', 'Given', 'Result'], list.slice().reverse().map(function (x) {
        return '<tr><td><code>' + esc(x.exchange_id) + '</code></td><td>' + utc(x.timestamp) + '</td><td>' + esc(x.audience) + '</td><td>' + esc(x.subject_svid) +
          '</td><td>' + esc(x.requested_scope || '-') + '</td><td>' + esc(x.attenuated_scope || 'nothing') + '</td><td>' +
          (x.status === 'ACTIVE' ? 'Allowed (bound)' : 'Denied: ' + esc(x.decision_reason || 'policy')) + '</td></tr>';
      }));
    });
    return out;
  }

  function mount(shell) {
    function load() {
      var at = shell.epoch();
      shell.getJSON('/api/v1/sts/inspector').then(function (data) {
        if (shell.epoch() === at) shell.$('tokensBody').innerHTML = page(data, Date.now());
      }).catch(function (err) {
        if (shell.epoch() === at) shell.$('tokensBody').innerHTML = '<p>Tokens could not be read: ' + esc(err.message) + '</p>';
      });
    }
    shell.register('access/tokens', { show: load, reset: function () { shell.$('tokensBody').innerHTML = ''; } });
  }

  var api = { page: page, mount: mount };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.BapTokens = api;
})(this);
