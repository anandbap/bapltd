// What agents can reach and who holds each credential: APIs and buckets as gateways report them,
// databases from issued certificates, and MCP setups discovery saw. No page shows a secret.
(function (root) {
  'use strict';

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
    });
  }
  function utc(t) { return t ? esc(String(t).replace('T', ' ').slice(0, 19)) + ' UTC' : '-'; }
  function table(heads, rows) {
    return '<table class="hist"><thead><tr>' + heads.map(function (h) { return '<th>' + h + '</th>'; }).join('') +
      '</tr></thead><tbody>' + rows.join('') + '</tbody></table>';
  }
  function row(cells) { return '<tr><td>' + cells.join('</td><td>') + '</td></tr>'; }

  // freshness never presents an old report as the current state.
  function freshness(g) {
    return g.stale ? '<strong>not reported since ' + utc(g.reported_at) + '</strong>' : 'reported ' + utc(g.reported_at);
  }

  function gateways(data, draw) {
    var list = data.gateways;
    if (!list) return '<p>not reported</p>';
    if (!list.length) return '<p>No gateway has reported.</p>';
    return list.map(function (g) { return '<h3>' + esc(g.gateway) + '</h3><p>' + freshness(g) + '</p>' + draw(g); }).join('');
  }

  function apis(data) {
    var note = data.truncated ? '<p>Call counts leave out older events.</p>' : '';
    return note + gateways(data, function (g) {
      if (!g.apis || !g.apis.length) return '<p>No APIs.</p>';
      return table(['API', 'Backend', 'Actions and requests', 'Recent calls'], g.apis.map(function (a) {
        var actions = Object.keys(a.actions || {}).sort().map(function (name) {
          return '<code>' + esc(name) + '</code>: ' + esc(a.actions[name].join(', '));
        }).join('<br>');
        return row([esc(a.name), esc(a.origin), actions, esc(a.recent_calls)]);
      }));
    });
  }

  function databases(data) {
    var ca = data.database_ca ? '' : '<p>Database certificates are off on this control plane.</p>';
    var note = data.truncated ? '<p>Older events are left out.</p>' : '';
    var list = data.databases;
    if (!list) return ca + '<p>not reported</p>';
    if (!list.length) return ca + note + '<p>No database certificate is in the log that was read.</p>';
    return ca + note + '<p>Only databases an agent was given a certificate for are listed.</p>' +
      table(['Database and role', 'Certificates', 'Agent instances', 'Last issued'], list.map(function (d) {
        return row(['<code>' + esc(d.resource) + '</code>', esc(d.certificates), esc(d.instances), utc(d.last_issued)]);
      }));
  }

  function mcp(page) {
    var list = page.findings;
    var head = '<p>MCP servers that discovery saw configured on workstations. This is not a list of every MCP server, ' +
      'and a configuration does not show the server was used.</p>';
    if (!list) return head + '<p>not reported</p>';
    if (!list.length) return head + '<p>Discovery has reported none.</p>';
    var more = page.total > list.length ? '<p>Showing ' + esc(list.length) + ' of ' + esc(page.total) + '.</p>' : '';
    return head + more + table(['Server', 'Workstation', 'Client', 'Mediation', 'Approval', 'Last seen'], list.map(function (a) {
      return row([esc(a.name), esc(a.instance_id), esc(a.client), esc(a.mediation || 'unknown'), esc(a.approval || 'unknown'), utc(a.last_seen)]);
    }));
  }

  function credentials(data) {
    var rows = [];
    (data.gateways || []).forEach(function (g) {
      var seen = g.stale ? ' (not reported since ' + utc(g.reported_at) + ')' : '';
      var holder = 'Gateway ' + esc(g.gateway) + seen;
      (g.apis || []).forEach(function (a) {
        rows.push(row(['API ' + esc(a.name), holder, 'variable <code>' + esc(a.credential_env) + '</code>, sent as ' + esc(a.credential_header)]));
      });
      (g.buckets || []).forEach(function (b) {
        rows.push(row(['S3 bucket ' + esc(b.name), holder, 'assumes <code>' + esc(b.role_arn) + '</code>']));
      });
      if (g.github) rows.push(row(['GitHub API', holder, 'a GitHub token added to granted requests']));
    });
    if (data.database_ca) {
      rows.push(row(['Databases', 'Control plane (certificate authority)', 'a short-lived certificate for each agent instance']));
    }
    var gone = data.gateways ? '' : '<p>Gateway credentials: not reported.</p>';
    if (!rows.length) return gone + '<p>No credential has been reported.</p>';
    return gone + '<p>Who holds what. Secret values are never reported.</p>' + table(['For', 'Held by', 'How'], rows);
  }

  function mount(shell) {
    function page(hash, id, url, draw) {
      function load() {
        var at = shell.epoch();
        shell.getJSON(url).then(function (data) {
          if (shell.epoch() === at) shell.$(id).innerHTML = draw(data);
        }).catch(function (err) {
          if (shell.epoch() === at) shell.$(id).innerHTML = '<p>This could not be read: ' + esc(err.message) + '</p>';
        });
      }
      shell.register(hash, { show: load, reset: function () { shell.$(id).innerHTML = ''; } });
    }
    page('resources/apis', 'resApis', '/api/v1/resources', apis);
    page('resources/databases', 'resDatabases', '/api/v1/resources', databases);
    page('resources/mcp', 'resMcp', '/api/v1/discovery/shadow-it/findings?kind=mcp_config&state=present&limit=100', mcp);
    page('resources/credentials', 'resCredentials', '/api/v1/resources', credentials);
  }

  var api = { apis: apis, databases: databases, mcp: mcp, credentials: credentials, mount: mount };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.BapResources = api;
})(this);
