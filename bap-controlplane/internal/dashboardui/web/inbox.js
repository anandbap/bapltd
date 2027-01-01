// The inbox: everything that waits for a person. A call is decided here; the other kinds are decided
// on the pages that already decide them.
(function (root) {
  'use strict';
  var esc = (typeof module !== 'undefined' && module.exports ? require('./ui.js') : root.BapUI).esc;
  var SIGN_IN = '/api/v1/write-approvals/auth/start';
  var NAMES = { call: 'Call', access: 'Access request', escalation: 'Step up', agent_program: 'New program', workstation: 'Passkey approval' };

  function signIn(text) { return '<p class="notice">' + esc(text) + ' <a class="btn" href="' + SIGN_IN + '" data-signin="1">Sign in to approve</a></p>'; }

  function actions(item) {
    if (!item.can_decide) return '';
    if (item.kind === 'call') {
      return '<button type="button" class="btn btn-primary" data-approve="' + esc(item.id) + '">Approve</button> ' +
        '<button type="button" class="btn btn-danger" data-deny="' + esc(item.id) + '">Deny</button>';
    }
    return '<a class="btn" href="' + esc(item.decide_at) + '">Open to decide</a>';
  }

  // list draws the items as they came, oldest first. The one the address names is marked.
  function list(data, hash) {
    var items = (data && data.items) || [];
    var html = data && data.warning ? '<div class="banner" role="alert">' + esc(data.warning) + '</div>' : '';
    html += items.length ? items.map(function (item) {
      var here = hash === '#inbox/' + item.kind + '/' + item.id;
      return '<article class="card' + (here ? ' selected' : '') + '"' + (here ? ' aria-current="true"' : '') + '><h3>' +
        esc(item.title) + '</h3><p>' + esc(NAMES[item.kind] || item.kind) + ' · ' + esc(item.who) + ' · ' + esc(item.created_at) + '</p>' +
        (item.detail ? '<p>' + esc(item.detail) + '</p>' : '') + actions(item) + '</article>';
    }).join('') : '<p class="empty">Nothing is waiting.</p>';
    if (data && data.teams) html += '<p class="hint">Teams messages: ' + esc(data.teams) + '</p>';
    return html;
  }

  var shell, box, fetcher = null;

  function hash() { return (root.location && root.location.hash) || ''; }

  // approverOnly serves a person who may approve calls but has no console role.
  function approverOnly(get) {
    fetcher = get || fetcher;
    box.hidden = false;
    return fetcher('/api/v1/write-approvals').then(function (res) {
      if (!res.ok) { box.innerHTML = signIn('Sign in to see the calls that wait for you.'); return; }
      return res.json().then(function (reply) {
        var items = (reply.requests || []).filter(function (q) { return q.status === 'pending'; }).map(function (q) {
          var op = q.operation || {};
          return { kind: 'call', id: q.id, title: op.action + ' on ' + op.resource, who: op.user_email || op.subject,
            detail: op.detail, created_at: q.requested_at, can_decide: true };
        });
        box.innerHTML = list({ items: items }, hash());
      });
    }, function (err) { box.innerHTML = '<p class="notice">The calls could not be read: ' + esc(err.message) + '</p>'; });
  }

  function load() {
    var at = shell.epoch();
    return shell.getJSON('/api/v1/inbox').then(function (data) {
      if (shell.epoch() === at) box.innerHTML = list(data, hash());
    }, function (err) {
      if (shell.epoch() === at) box.innerHTML = '<p class="notice">The inbox could not be read: ' + esc(err.message) + '</p>';
    });
  }

  function decide(button, id, approve) {
    button.disabled = true;
    var url = '/api/v1/write-approvals/' + encodeURIComponent(id) + '/decide';
    var alone = !!fetcher;
    var sent = alone
      ? fetcher(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ approve: approve }) }).then(function (res) {
        if (!res.ok) throw Object.assign(new Error('HTTP ' + res.status), { status: res.status });
      })
      : shell.post(url, { approve: approve });
    return sent.then(function () { return alone ? approverOnly() : load(); }, function (err) {
      button.disabled = false;
      var text = String(err.message).replace(/^HTTP \d+: /, '');
      var said = err.status === 401 ? signIn('Approving needs your own sign-in.') : '<p class="notice" role="alert">Not decided: ' + esc(text) + '</p>';
      box.innerHTML = said + box.innerHTML;
    });
  }

  function mount(host) {
    shell = host;
    fetcher = null;
    box = shell.$('inboxBody');
    if (!box) return;
    box.addEventListener('click', function (e) {
      var b = e.target.closest('button, a[data-signin]');
      if (!b || b.disabled) return;
      if (b.dataset.signin) {
        // The sign-in leaves this page, so the item asked for is kept for the way back.
        try { root.sessionStorage.setItem('bap_return', hash() || '#inbox'); } catch (_) {}
      } else if (b.dataset.approve) decide(b, b.dataset.approve, true);
      else if (b.dataset.deny) decide(b, b.dataset.deny, false);
    });
    var onHash = null;
    shell.register('inbox', {
      show: function () {
        fetcher = null;
        load();
        // A link to another item keeps the same page, so the mark is moved here.
        if (root.addEventListener && !onHash) { onHash = function () { if (hash().indexOf('#inbox') === 0) load(); }; root.addEventListener('hashchange', onHash); }
      },
      hide: function () { if (onHash) { root.removeEventListener('hashchange', onHash); onHash = null; } },
      reset: function () { box.innerHTML = ''; }
    });
  }

  var api = { list: list, mount: mount, approverOnly: approverOnly };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.BapInbox = api;
})(this);
