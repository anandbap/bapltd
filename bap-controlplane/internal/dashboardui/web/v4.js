// The v4 console: sign-in, the menu, and which page is shown. Pages register themselves with the shell.
// Hiding here only tidies the screen; the control plane is what refuses the data.
(function (root) {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var BapNav = root.BapNav;

  var token = '';
  // The same tab-only storage v3 uses, so one sign-in serves both.
  try { token = sessionStorage.getItem('bap_admin_token') || ''; } catch (_) {}
  var query = new URLSearchParams(location.search);
  if (query.get('token') || query.get('admin_token')) {
    token = query.get('token') || query.get('admin_token');
    query.delete('token'); query.delete('admin_token');
    history.replaceState(null, '', location.pathname + (query.toString() ? '?' + query : '') + (location.hash || ''));
    keep();
  }
  function keep() {
    try {
      if (token) sessionStorage.setItem('bap_admin_token', token);
      else sessionStorage.removeItem('bap_admin_token');
    } catch (_) {}
  }

  var role = '', epoch = 0, current = '', resolving = null, discoverAsked;
  var pages = {}, modules = [], shown = [];

  function say(text) { $('notice').textContent = text; $('notice').hidden = !text; }

  function register(hash, module) {
    (pages[hash] = pages[hash] || []).push(module);
    if (modules.indexOf(module) === -1) modules.push(module);
  }

  function request(url, options) {
    var o = {}, headers = {};
    Object.keys(options || {}).forEach(function (k) { o[k] = options[k]; });
    Object.keys(o.headers || {}).forEach(function (k) { headers[k] = o.headers[k]; });
    if (token) { headers['Authorization'] = 'Bearer ' + token; headers['X-BAP-Admin-Token'] = token; }
    o.headers = headers;
    o.credentials = 'same-origin';
    return fetch(url, o);
  }

  // apiFetch rejects anything but success. A refused request asks again who is signed in.
  function apiFetch(url, options) {
    return request(url, options).then(function (r) {
      if (r.ok) return r;
      return r.text().then(function (body) {
        var message = body;
        try { var data = JSON.parse(body); message = data.error || data.message || body; } catch (_) {}
        var err = new Error('HTTP ' + r.status + ': ' + message);
        err.status = r.status;
        if ((r.status === 401 || r.status === 403) && role) resolveRole();
        throw err;
      });
    });
  }

  function getJSON(url) {
    var abort = typeof AbortController === 'function' ? new AbortController() : null;
    var timer = abort && setTimeout(function () { abort.abort(); }, 5000);
    var done = function () { if (timer) clearTimeout(timer); };
    return apiFetch(url, { cache: 'no-store', signal: abort ? abort.signal : undefined })
      .then(function (r) { return r.json(); })
      .then(function (data) { done(); return data; }, function (err) { done(); throw err; });
  }

  function post(url, body) {
    return apiFetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
      .then(function (r) { return r.json().catch(function () { return {}; }); });
  }

  // askRole says who is signed in: a role, '' for nobody, or null when the control plane did not answer.
  function askRole() {
    var me = function () {
      return request('/admin/me', { cache: 'no-store' }).then(function (r) {
        if (r.status === 401 || r.status === 403 || r.status === 404) return '';
        if (!r.ok) return null;
        return r.json().then(BapNav.role);
      });
    };
    var asked = !token ? me() : request('/api/v1/admin/inspector/data', { cache: 'no-store' }).then(function (r) {
      if (r.ok) return 'admin';
      return r.status === 401 || r.status === 403 ? me() : null;
    });
    return asked.catch(function () { return null; });
  }

  function resolveRole() {
    if (!resolving) {
      resolving = askRole().then(function (next) {
        resolving = null;
        if (next === null) { say('The control plane cannot be reached.'); return role; }
        setRole(next);
        return role;
      });
    }
    return resolving;
  }

  // forget empties every page, so nothing the last role could read stays behind a hidden menu.
  function forget() {
    epoch++;
    modules.forEach(function (m) { if (m.reset) m.reset(); });
    ['list', 'assurance', 'panel'].forEach(function (id) { $(id).innerHTML = ''; });
    if ($('detail').open) $('detail').close();
  }

  function setRole(next) {
    if (next === role) return;
    shown.forEach(function (m) { if (m.hide) m.hide(); });
    shown = [];
    role = next;
    forget();
    route();
  }

  function each(selector, fn) { Array.prototype.forEach.call(document.querySelectorAll(selector), fn); }

  function draw(hash) {
    var admin = role === 'admin';
    each('[data-admin-control]', function (el) { el.hidden = !admin; });
    each('[data-view]', function (el) {
      var here = el.getAttribute('data-view').split(' ').indexOf(hash) !== -1;
      el.hidden = !here || (el.hasAttribute('data-admin-control') && !admin);
    });
    var list = BapNav.pages(role), page = list.filter(function (p) { return p.hash === hash; })[0];
    var menus = [];
    list.forEach(function (p) { if (!menus.some(function (m) { return m.menu === p.menu; })) menus.push(p); });
    var link = function (p, text, on) { return '<a href="#' + p.hash + '"' + (on ? ' aria-current="page"' : '') + '>' + text + '</a>'; };
    $('menu').innerHTML = menus.map(function (p) { return link(p, p.menu, page && p.menu === page.menu); }).join('');
    var subs = page ? list.filter(function (p) { return p.menu === page.menu; }) : [];
    $('submenu').innerHTML = subs.length > 1 ? subs.map(function (p) { return link(p, p.title, p.hash === hash); }).join('') : '';
    var title = page ? (page.title === 'Calls' ? 'Activity' : page.title) : 'Console';
    $('heading').textContent = title;
    document.title = 'BAP - ' + title;
    $('signout').hidden = !role;
    $('signin').hidden = !!role;
  }

  function route() {
    var hash = BapNav.resolve(location.hash, role);
    epoch++;
    shown.forEach(function (m) { if (m.hide) m.hide(); });
    current = hash;
    say(role ? '' : 'Sign in to use the console.');
    draw(hash);
    shown = (pages[hash] || []).slice();
    shown.forEach(function (m) {
      // The discovery page may have been asked for one workstation.
      if (m.discovery) { m.show(discoverAsked); discoverAsked = undefined; }
      else m.show();
    });
  }

  function signIn() {
    $('signin').hidden = false;
    $('adminToken').focus();
  }

  function signOut() {
    token = '';
    keep();
    setRole('');
    // A provider sign-in is a cookie, which only the server can clear.
    fetch('/admin/signout', { credentials: 'same-origin' }).catch(function () {});
  }

  function openCall(id) {
    var at = epoch;
    $('panel').textContent = 'Reading…';
    if (!$('detail').open) $('detail').showModal();
    getJSON('/api/v1/calls/' + encodeURIComponent(id)).then(function (d) {
      if (at !== epoch) return;
      $('panel').innerHTML = root.BapCalls.panel(d);
      $('panel').dataset.call = id;
    }).catch(function (err) { if (at === epoch) $('panel').textContent = 'This call could not be read: ' + err.message; });
  }

  function reveal(button) {
    var into = button.parentNode.querySelector('.revealed'), at = epoch;
    post('/api/v1/prompts/reveal', { session_id: button.dataset.reveal }).then(function (data) {
      if (at !== epoch) return;
      var pre = document.createElement('pre');
      pre.textContent = data.items.map(function (i) { return i.kind + ': ' + i.text; }).join('\n\n') || 'No prompt text was captured.';
      into.replaceChildren(pre);
      button.disabled = true;
    }).catch(function (err) { if (at === epoch) into.textContent = err.message; });
  }

  function revoke(button) {
    var grant = button.dataset.revoke === 'grant';
    var stops = grant ? 'This stops this grant and every grant delegated from it.' :'This stops this running agent and every agent it started.';
    if (!root.confirm(stops + ' Continue?')) return;
    var target = button.dataset.target;
    post(grant ? '/api/v1/grants/revoke' : '/api/v1/instances/revoke', grant ? { grant_id: target } : { instance_id: target })
      .then(function () { var id = $('panel').dataset.call; route(); openCall(id); })
      .catch(function (err) { root.alert('Not revoked: ' + err.message); });
  }

  // ---- the two pages the shell owns ----
  function loadCalls() {
    var at = epoch, params = new URLSearchParams();
    new FormData($('filters')).forEach(function (value, key) { if (value) params.set(key, value); });
    return getJSON('/api/v1/calls' + (params.toString() ? '?' + params : '')).then(function (data) {
      if (at !== epoch) return;
      say(data.truncated ? 'The list is cut off: older calls are not shown.' : '');
      $('list').innerHTML = data.calls.map(root.BapCalls.row).join('') || '<p>No calls match.</p>';
    }).catch(function (err) {
      if (at !== epoch) return;
      $('list').innerHTML = '';
      say('Activity could not be read: ' + err.message);
    });
  }

  function loadAssurance() {
    var at = epoch;
    return getJSON('/api/v1/assurance').then(function (report) {
      if (at !== epoch) return;
      $('assurance').innerHTML = root.BapAssurance.page(report);
    }).catch(function (err) {
      if (at !== epoch) return;
      $('assurance').innerHTML = '';
      say('Security Assurance could not be read: ' + err.message);
    });
  }

  // ---- the screens shared with v3 and /agents ----
  function hostShared() {
    var admin = function () { return role === 'admin'; };
    var live = function () { return true; };
    var shared = { getJSON: getJSON, apiFetch: apiFetch, isAdmin: admin, isLive: live, requireAdminLogin: signIn };
    var with_ = function (more) {
      var o = {};
      Object.keys(shared).forEach(function (k) { o[k] = shared[k]; });
      Object.keys(more).forEach(function (k) { o[k] = more[k]; });
      return o;
    };
    if (root.BAPAdmin) {
      root.BAPAdmin.init(with_({ onDecision: function () {} }));
      var policy = { show: function () { root.BAPAdmin.show(); }, hide: function () { root.BAPAdmin.hide(); }, reset: function () { root.BAPAdmin.authChanged(); } };
      ['access/approvals', 'policies/cedar', 'settings/platform'].forEach(function (hash) { register(hash, policy); });
      register('activity/events', { show: function () { root.BAPAdmin.events(true); }, hide: function () { root.BAPAdmin.events(false); } });
    }
    if (root.BAPLayers) {
      root.BAPLayers.init(with_({ isSignedIn: function () { return !!role; }, enclaveOnly: function () { return role === 'enclave'; } }));
      register('policies/layers', { show: function () { root.BAPLayers.show(); }, hide: function () { root.BAPLayers.hide(); }, reset: function () { root.BAPLayers.authChanged(); } });
    }
    if (root.BAPDiscovery) {
      root.BAPDiscovery.init(with_({ hasAdminToken: admin }));
      register('agents/discovery', { discovery: true, show: function (instance) { root.BAPDiscovery.show(instance); }, hide: function () { root.BAPDiscovery.hide(); }, reset: function () { root.BAPDiscovery.authChanged(); } });
    }
    if (root.BapRegistry) {
      // Administrator only: asking as anyone else would be refused and read as a sign-out.
      var registry = { show: function () { if (admin()) root.BapRegistry.show(); }, hide: function () { root.BapRegistry.hide(); }, reset: function () { root.BapRegistry.reset(); } };
      Object.keys(VIEW).forEach(function (hash) { register(hash, registry); });
    }
  }

  // Which /agents view each v4 page shows.
  var VIEW = {
    'agents/programs': 'programs', 'agents/instances': 'agents', access: 'access', 'policies/roles': 'roles',
    'policies/rules': 'rules', 'settings/enrollment': 'enroll', 'settings/passkeys': 'passkeys', 'settings/network': 'settings'
  };
  root.BapHost = {
    token: function () { return token; },
    page: function () { return VIEW[current] || 'attention'; },
    signedOut: function () { if (role) resolveRole(); }
  };

  var shell = {
    $: $, getJSON: getJSON, apiFetch: apiFetch, post: post, register: register, say: say, signIn: signIn, openCall: openCall,
    token: function () { return token; },
    role: function () { return role; },
    epoch: function () { return epoch; },
    confirm: function (text) { return root.confirm(text); },
    discover: function (instance) { discoverAsked = instance; location.hash = '#agents/discovery'; }
  };

  // start runs after every page's script has loaded.
  shell.start = function () {
    register('assurance', { show: loadAssurance });
    register('activity', { show: loadCalls });
    ['BapSessions', 'BapMachines', 'BapTokens', 'BapHome', 'BapResources', 'BapGrants', 'BapHealth',
      'BapFreeze', 'BapInbox', 'BapSetup', 'BapAddApi', 'BapPolicy'].forEach(function (name) { if (root[name]) root[name].mount(shell); });
    hostShared();

    $('menuToggle').addEventListener('click', function () {
      var open = String($('side').className).indexOf('open') === -1;
      $('side').className = open ? 'side open' : 'side';
    });
    $('menu').addEventListener('click', function () { $('side').className = 'side'; });
    // A provider sign-in leaves this page, so the item asked for is kept for the way back.
    $('providerSignIn').addEventListener('click', function () {
      try { sessionStorage.setItem('bap_return', location.hash || ''); } catch (_) {}
    });

    $('list').addEventListener('click', function (e) {
      var row = e.target.closest('[data-call]');
      if (row) openCall(row.dataset.call);
    });
    $('assurance').addEventListener('click', function (e) {
      var button = e.target.closest('[data-call]');
      if (button) openCall(button.dataset.call);
    });
    $('panel').addEventListener('click', function (e) {
      var button = e.target.closest('button');
      if (!button) return;
      if (button.dataset.reveal) reveal(button);
      if (button.dataset.revoke) revoke(button);
    });
    $('close').addEventListener('click', function () { $('detail').close(); });
    $('filters').addEventListener('submit', function (e) { e.preventDefault(); epoch++; loadCalls(); });
    $('signout').addEventListener('click', signOut);
    $('signin').addEventListener('submit', function (e) {
      e.preventDefault();
      token = $('adminToken').value.trim();
      $('adminToken').value = '';
      keep();
      resolveRole().then(function (now) { if (!now && token) say('That admin token was not accepted.'); });
    });
    root.addEventListener('hashchange', route);
    fetch('/dashboard-config').then(function (r) { return r.json(); }).then(function (c) { $('providerSignIn').hidden = !c.admin_signin; }).catch(function () {});
    draw('');
    return resolveRole().then(function (now) {
      var back = '';
      try { back = sessionStorage.getItem('bap_return') || ''; sessionStorage.removeItem('bap_return'); } catch (_) {}
      if (!now) {
        // A person who may only approve has no console role, but must still reach a waiting call.
        var asked = back || location.hash;
        if (asked.indexOf('#inbox') === 0 && root.BapInbox) root.BapInbox.approverOnly(root.fetch.bind(root));
        return say('Sign in to use the console.');
      }
      if (back.indexOf('#inbox') === 0 && back !== location.hash) location.hash = back;
    });
  };

  root.BapShell = shell;
})(window);
