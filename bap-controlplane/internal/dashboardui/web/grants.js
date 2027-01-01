// The life of each grant, and who delegated to whom. Revoke says what it stops.
(function (root) {
  'use strict';

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
    });
  }
  function utc(t) { return t ? esc(String(t).replace('T', ' ').slice(0, 19)) : 'unknown'; }

  function state(g) {
    switch (g.state) {
      case 'live': return 'Live, not used';
      case 'used': return 'Used ' + g.uses + (g.max_uses ? ' of ' + g.max_uses : '');
      case 'expired_unused': return 'Expired, never used';
      case 'revoked': return 'Revoked by ' + (g.revoked_by || 'unknown');
      default: return 'Expiry unknown';
    }
  }

  // Only an administrator, and only on a live grant.
  function buttons(g, admin) {
    if (!admin || g.state !== 'live') return '';
    var out = '<button class="btn" data-revoke="grant" data-target="' + esc(g.grant_id) + '">Revoke this grant</button>';
    if (g.instance_id) out += ' <button class="btn" data-revoke="instance" data-target="' + esc(g.instance_id) + '">Revoke this agent and its children</button>';
    return out;
  }

  function what(g) { return '<code>' + esc(g.action) + '</code> ' + esc(g.resource || ''); }
  function who(g) { return esc(g.agent || g.instance_id || 'unknown'); }
  function left(data) { return data.truncated ? '<p>Older events are left out, so some grants are missing.</p>' : ''; }

  function grants(data, admin) {
    var list = data.grants;
    if (!list) return '<p>not reported</p>';
    if (!list.length) return left(data) + '<p>No grant is in the log that was read.</p>';
    return left(data) + '<table class="hist"><thead><tr><th>Agent</th><th>Person</th><th>Allowed to</th><th>Issued (UTC)</th><th>Expires (UTC)</th><th>State</th><th></th></tr></thead><tbody>' +
      list.map(function (g) {
        return '<tr><td>' + who(g) + '</td><td>' + esc(g.person || 'unknown') + '</td><td>' + what(g) + '</td><td>' + utc(g.issued) + '</td><td>' +
          utc(g.expires) + '</td><td>' + esc(state(g)) + '</td><td>' + buttons(g, admin) + '</td></tr>';
      }).join('') + '</tbody></table>';
  }

  // delegation draws each chain as a tree of agent instances, the first delegator at the top.
  function delegation(data, admin) {
    var list = data.grants;
    if (!list) return '<p>not reported</p>';
    var roots = Object.create(null);
    list.forEach(function (g) {
      if (!g.lineage || g.lineage.length < 2) return;
      var level = roots;
      g.lineage.forEach(function (id) {
        level[id] = level[id] || { children: Object.create(null) };
        level = level[id].children;
      });
    });
    var held = Object.create(null);
    list.forEach(function (g) { (held[g.instance_id] = held[g.instance_id] || []).push(g); });
    function draw(level) {
      return '<ul>' + Object.keys(level).map(function (id) {
        var own = (held[id] || []).map(function (g) {
          return '<div>' + what(g) + ' · ' + esc(state(g)) + ' ' + buttons(g, admin) + '</div>';
        }).join('') || '<div>No grant of its own in the log that was read.</div>';
        var name = held[id] && held[id][0].agent ? esc(held[id][0].agent) + ' · ' : '';
        return '<li>' + name + '<code>' + esc(id) + '</code>' + own + draw(level[id].children) + '</li>';
      }).join('') + '</ul>';
    }
    if (!Object.keys(roots).length) return left(data) + '<p>No delegated grant is in the log that was read.</p>';
    return left(data) + draw(roots);
  }

  function mount(shell) {
    function page(hash, id, draw) {
      function load() {
        var at = shell.epoch();
        shell.getJSON('/api/v1/access/grants').then(function (data) {
          if (shell.epoch() === at) shell.$(id).innerHTML = draw(data, shell.role() === 'admin');
        }).catch(function (err) {
          if (shell.epoch() === at) shell.$(id).innerHTML = '<p>Grants could not be read: ' + esc(err.message) + '</p>';
        });
      }
      shell.register(hash, { show: load, reset: function () { shell.$(id).innerHTML = ''; } });
      shell.$(id).addEventListener('click', function (e) {
        var button = e.target.closest('button');
        if (!button || !button.dataset.revoke) return;
        var grant = button.dataset.revoke === 'grant', target = button.dataset.target;
        var stops = grant ? 'This stops this grant and every grant delegated from it.' : 'This stops this running agent and every agent it started.';
        if (!shell.confirm(stops + ' Continue?')) return;
        shell.post(grant ? '/api/v1/grants/revoke' : '/api/v1/instances/revoke', grant ? { grant_id: target } : { instance_id: target })
          .then(load)
          .catch(function (err) { shell.say('Not revoked: ' + err.message); });
      });
    }
    page('access/grants', 'grantsBody', grants);
    page('access/delegation', 'delegationBody', delegation);
  }

  var api = { grants: grants, delegation: delegation, mount: mount };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.BapGrants = api;
})(this);
