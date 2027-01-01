// Policy history: who published what, when and why, what changed, and how to go back.
(function (root) {
  'use strict';

  var esc = (typeof require === 'function' ? require('./ui.js') : root.BapUI).esc;
  var maxCells = 4000000; // two policies of about 2000 lines each

  // diff compares two texts line by line. It returns null when they are too large to compare.
  function diff(before, after) {
    var a = String(before).split('\n'), b = String(after).split('\n'), i, j;
    if (a.length * b.length > maxCells) return null;
    var same = [];
    for (i = a.length; i >= 0; i--) {
      same[i] = [];
      for (j = b.length; j >= 0; j--) {
        same[i][j] = i === a.length || j === b.length ? 0
          : a[i] === b[j] ? same[i + 1][j + 1] + 1 : Math.max(same[i + 1][j], same[i][j + 1]);
      }
    }
    var out = [];
    for (i = 0, j = 0; i < a.length || j < b.length;) {
      if (i < a.length && j < b.length && a[i] === b[j]) { out.push({ t: ' ', line: a[i] }); i++; j++; }
      else if (i < a.length && (j === b.length || same[i + 1][j] >= same[i][j + 1])) { out.push({ t: '-', line: a[i] }); i++; }
      else { out.push({ t: '+', line: b[j] }); j++; }
    }
    return out;
  }

  function changes(older, newer) {
    if (!older) return '<pre>' + esc(newer.policy_cedar) + '</pre>';
    var lines = diff(older.policy_cedar, newer.policy_cedar);
    if (!lines) return '<p>This policy is too large to compare line by line.</p><pre>' + esc(newer.policy_cedar) + '</pre>';
    return '<pre>' + lines.map(function (l) { return esc(l.t + ' ' + l.line); }).join('\n') + '</pre>';
  }

  // history draws the versions, newest first. The policy in use has no Restore.
  function history(data, admin) {
    var versions = (data && data.versions) || [];
    if (!versions.length) return '<p class="empty">No published policy yet.</p>';
    var inUse = false;
    return '<div id="restorePreview"></div>' + versions.map(function (v, i) {
      var current = !inUse && v.digest === data.current_digest;
      if (current) inUse = true;
      return '<article class="card"><h3>Version ' + esc(v.version) + (current ? ' (in use)' : '') + '</h3>' +
        '<p>' + esc(v.by || 'Set when the server started') + ' · ' + esc(v.at) + (v.reason ? ' · ' + esc(v.reason) : '') + '</p>' +
        '<details><summary>What changed</summary>' + changes(versions[i + 1], v) + '</details>' +
        (admin && !current ? '<button type="button" class="btn" data-restore="' + esc(v.version) + '">Restore</button>' : '') +
        '</article>';
    }).join('');
  }

  // preview is what restoring would change, with the button that does it.
  function preview(version, result, frozen) {
    var replay = result && result.replay;
    var tested = replay && replay.commands_replayed
      ? '<p>Tested against ' + esc(replay.commands_replayed) + ' recorded commands: ' + esc(replay.newly_denied) +
        ' would newly be denied and ' + esc(replay.newly_allowed) + ' newly allowed.</p>' +
        (replay.rows || []).slice(0, 20).map(function (r) {
          return '<p>Newly ' + esc(r.change) + ': ' + esc(r.command) + '</p>';
        }).join('')
      : '<p>There are no recorded commands to test against.</p>';
    return '<div class="banner"><h3>Restore version ' + esc(version) + '?</h3>' + tested +
      (frozen ? '<p>All agents are frozen. Restoring keeps them frozen.</p>' : '') +
      '<div class="form-row"><label for="restoreReason">Why are you restoring it?</label><input id="restoreReason" autocomplete="off"></div>' +
      '<button type="button" class="btn btn-primary" data-confirm="' + esc(version) + '">Restore version ' + esc(version) + '</button></div>';
  }

  function mount(shell) {
    var box = shell.$('policyHistory');
    if (!box) return;
    var data = null, tested = null;

    function say(html) { var el = shell.$('restorePreview'); if (el) el.innerHTML = html; }

    function load() {
      var at = shell.epoch();
      data = tested = null;
      return shell.getJSON('/api/v1/policy/history').then(function (d) {
        if (shell.epoch() !== at) return;
        data = d;
        box.innerHTML = history(d, shell.role() === 'admin');
      }, function (err) {
        if (shell.epoch() === at) box.innerHTML = '<p class="notice">Policy history could not be read: ' + esc(err.message) + '</p>';
      });
    }

    // test shows what the old policy would do. The restore button comes only with the answer.
    function test(version) {
      var old = data && data.versions.filter(function (v) { return String(v.version) === version; })[0];
      if (!old) return;
      var at = shell.epoch();
      tested = null;
      say('<p role="status">Testing version ' + esc(version) + '…</p>');
      return shell.post('/api/v1/policies/cedar/simulate', { draft_policy: old.policy_cedar, scenarios: [], since: '30d' }).then(function (result) {
        if (shell.epoch() !== at) return;
        tested = old.version;
        say(preview(old.version, result, data.kill_switch));
      }, function (err) { if (shell.epoch() === at) say('<p class="notice">The test failed, so nothing was restored: ' + esc(err.message) + '</p>'); });
    }

    function restore(version) {
      if (!data || String(tested) !== version) return;
      var reason = String((shell.$('restoreReason') || {}).value || '').trim();
      if (!reason) { shell.say('Say why you are restoring this policy.'); return; }
      var at = shell.epoch();
      var body = { version: tested, expected_version: data.current_version, reason: reason };
      tested = null;
      return shell.post('/api/v1/policy/restore', body).then(function (bundle) {
        if (shell.epoch() !== at) return;
        shell.say('Restored. It is now version ' + bundle.version + '. Press "Reload current policy" before you edit.');
        return load();
      }, function (err) { if (shell.epoch() === at) say('<p class="notice">Not restored: ' + esc(err.message) + '</p>'); });
    }

    box.addEventListener('click', function (e) {
      var b = e.target.closest('button');
      if (!b || b.disabled) return;
      if (b.dataset.restore) test(b.dataset.restore);
      else if (b.dataset.confirm) restore(b.dataset.confirm);
    });
    shell.register('policies/cedar', { show: load, reset: function () { data = tested = null; box.innerHTML = ''; } });
  }

  var api = { diff: diff, history: history, preview: preview, mount: mount };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.BapPolicy = api;
})(this);
