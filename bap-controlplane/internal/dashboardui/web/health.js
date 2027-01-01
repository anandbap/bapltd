// Separate health checks, each with its evidence, and the audit log download. There is no overall
// "healthy".
(function (root) {
  'use strict';

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
    });
  }

  var words = { ok: 'OK', warning: 'Warning', failing: 'Failing', not_reported: 'Not reported', not_connected: 'Not connected', unconfirmed: 'Not confirmed' };

  function health(data, admin) {
    var list = data.checks;
    var body = list ? '<table class="hist"><thead><tr><th>Check</th><th>State</th><th>Detail</th></tr></thead><tbody>' + list.map(function (c) {
      var state = Object.prototype.hasOwnProperty.call(words, c.state) ? words[c.state] : words.not_reported;
      return '<tr><td>' + esc(c.name) + '</td><td>' + state + '</td><td>' + esc(c.detail) + '</td></tr>';
    }).join('') + '</tbody></table><p>Version ' + esc(data.version) + ' · ' + esc(data.events) + ' events in the log.</p>' : '<p>Health checks: not reported</p>';
    if (!admin) return body;
    return body + '<h3>Audit log</h3><p>Prompt text is left out. Each download is recorded.</p>' +
      '<button class="btn" data-export="jsonl">Download audit log</button> <button class="btn" data-export="cef">Download as CEF</button>' +
      '<p>To check a download: <code>bap-verify-audit &lt;file&gt;</code></p>';
  }

  function mount(shell) {
    var el = function () { return shell.$('healthBody'); };
    function load() {
      var at = shell.epoch();
      shell.getJSON('/api/v1/admin/health').then(function (data) {
        if (shell.epoch() === at) el().innerHTML = health(data, shell.role() === 'admin');
      }).catch(function (err) {
        if (shell.epoch() === at) el().innerHTML = '<p>Health could not be read: ' + esc(err.message) + '</p>';
      });
    }
    // A plain link would not carry the token, and getJSON gives up after five seconds.
    function download(format) {
      var name = 'bap-audit.' + format;
      shell.apiFetch('/api/v1/audit/export?format=' + format, { cache: 'no-store' }).then(function (r) {
        var sent = /filename="([^"]+)"/.exec(r.headers.get('Content-Disposition') || '');
        if (sent) name = sent[1];
        return r.blob();
      }).then(function (blob) {
        var link = document.createElement('a');
        link.href = URL.createObjectURL(blob);
        link.download = name;
        link.click();
        setTimeout(function () { URL.revokeObjectURL(link.href); }, 1000);
      }).catch(function (err) { shell.say('Not downloaded: ' + err.message); });
    }
    shell.register('settings/health', { show: load, reset: function () { el().innerHTML = ''; } });
    el().addEventListener('click', function (e) {
      var button = e.target.closest('button');
      if (button && button.dataset.export) download(button.dataset.export);
    });
  }

  var api = { health: health, mount: mount };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.BapHealth = api;
})(this);
