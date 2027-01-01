// "Add an API": name it, list its actions, say who may use them, then give the gateway its secret.
// An MCP server goes the same way without the list of actions.
(function (root) {
  'use strict';
  var ui = typeof module !== 'undefined' && module.exports ? require('./ui.js') : root.BapUI;
  var esc = ui.esc;

  function words(text) { return String(text || '').split(/[,\n]/).map(function (w) { return w.trim(); }).filter(Boolean); }

  // resourceFor turns "POST /orders/*/refund" into the resource a grant rule names: "/orders/*".
  function resourceFor(pattern) {
    var p = pattern.slice(pattern.indexOf(' ') + 1), star = p.indexOf('*');
    return star < 0 ? p : p.slice(0, star + 1);
  }

  // typedActions reads one "action = METHOD /path" on each line.
  function typedActions(text) {
    var out = {};
    String(text || '').split('\n').forEach(function (line) {
      if (!line.trim()) return;
      var m = /^\s*([^=\s*]+)\s*=\s*([A-Z]+ \/\S*)\s*$/.exec(line);
      if (!m) throw new Error('Write each line as: action = METHOD /path');
      (out[m[1]] = out[m[1]] || []).push(m[2]);
    });
    return out;
  }

  // accessRules turns the answers for each action into grant rules, call rules and the fields to send.
  function accessRules(actions, answers) {
    var out = { grants: [], calls: [], fields: {} }, seen = {};
    Object.keys(actions).forEach(function (action) {
      var a = answers[action] || {};
      words(a.who).forEach(function (agent) {
        actions[action].forEach(function (pattern) {
          var rule = { agent_type: agent.toLowerCase(), action: action, resource: resourceFor(pattern), months: 12 };
          var key = rule.agent_type + ' ' + action + ' ' + rule.resource;
          if (!seen[key]) { seen[key] = true; out.grants.push(rule); }
        });
      });
      var call = { action: action };
      if (a.field) {
        var max = String(a.max || '').trim(), n = Number(max);
        call.fields = {};
        call.fields[a.field] = max ? { type: 'number', max: String(n) === max ? n : max } : { type: 'string' };
        out.fields[action] = [a.field];
      }
      if (a.ask) call.approve_each_time = true;
      if (call.fields || call.approve_each_time) out.calls.push(call);
    });
    return out;
  }

  // gatewayState says what the gateways report about one name. Only their word makes it ready.
  function gatewayState(data, gateway, name) {
    var state = { ready: false, problem: '' };
    ((data && data.gateways) || []).forEach(function (g) {
      if (gateway && g.gateway !== gateway) return;
      (g.api_status || []).forEach(function (s) {
        if (s.name !== name) return;
        if (s.problem) state.problem = s.problem;
        else if (s.credential_present) state.ready = true;
      });
    });
    return state;
  }

  var shell, box, draft = null, turn = 0, timer = null;

  function fresh() { return { step: 1, kind: 'api', name: '', url: '', resource: '', gateway: '', secret_name: '', actions: {}, skipped: [], note: '' }; }

  function stop() { turn++; if (timer && root.clearTimeout) root.clearTimeout(timer); timer = null; }

  function form(title, html, button) {
    box.innerHTML = '<form class="card"><h2>' + esc(title) + '</h2>' + html +
      '<p class="field-error" id="addMessage" role="alert">' + esc(draft.note) + '</p>' +
      (button ? '<button type="submit" class="btn btn-primary">' + esc(button) + '</button> ' : '') +
      (draft.step > 1 ? '<button type="button" class="btn" data-action="restart">Start again</button>' : '') + '</form>';
  }

  function draw() {
    var d = draft;
    if (d.step === 1) {
      form('Step 1 of 4: what is it?', [
        { id: 'kind', label: 'Kind', type: 'select', value: d.kind, options: [{ value: 'api', label: 'API' }, { value: 'mcp', label: 'MCP server' }] },
        { id: 'name', label: 'Name', value: d.name, required: true },
        { id: 'url', label: 'Where it runs', value: d.url, required: true, hint: 'https://, or http://localhost.' },
        { id: 'resource', label: 'MCP only: its address at the gateway', value: d.resource },
        { id: 'gateway', label: 'Gateway', value: d.gateway, hint: 'Leave empty if you use one shared gateway.' },
        { id: 'secret_name', label: 'API only: name of its secret', value: d.secret_name, hint: 'Leave empty to use NAME_TOKEN.' }
      ].map(ui.field).join(''), 'Next');
    } else if (d.step === 2) {
      form('Step 2 of 4: what can it do?',
        '<div class="form-row"><label for="file">OpenAPI file (JSON)</label><input type="file" id="file" accept=".json,application/json"></div>' +
        ui.field({ id: 'openapi', label: 'Or paste the OpenAPI JSON', type: 'textarea', value: d.openapi }) +
        ui.field({ id: 'actions', label: 'Or type the actions', type: 'textarea', value: d.typed, hint: 'One on each line: orders.read = GET /orders/*' }), 'Next');
    } else if (d.step === 3) {
      var skipped = d.skipped.length ? '<div class="banner"><p>These are left out. The gateway will refuse them.</p><ul>' +
        d.skipped.map(function (s) { return '<li>' + esc(s) + '</li>'; }).join('') + '</ul></div>' : '';
      var html = d.kind === 'mcp' ? [
        { id: 'groups', label: 'Groups that may use it' },
        { id: 'emails', label: 'People that may use it' },
        { id: 'tools', label: 'Tools they may call', value: '*', hint: '* is every tool.' }
      ].map(ui.field).join('') : Object.keys(d.actions).map(function (action, i) {
        return '<fieldset><legend>' + esc(action) + ' (' + esc(d.actions[action].join(', ')) + ')</legend>' + [
          { id: 'who' + i, label: 'Agents that may use it' },
          { id: 'field' + i, label: 'Field to limit', hint: 'Optional, such as amount.' },
          { id: 'max' + i, label: 'Largest number' },
          { id: 'ask' + i, label: 'Ask a person each time', type: 'checkbox' }
        ].map(ui.field).join('') + '</fieldset>';
      }).join('');
      form('Step 3 of 4: who may use it?', skipped + html, 'Save');
    } else if (d.step === 4) {
      form('Step 4 of 4: give the gateway its secret',
        (d.kind === 'api' ? '<p>On the gateway’s machine, as the account that runs the gateway, run:</p><pre>bapgateway secret set ' + esc(d.secret_name) + '</pre>' +
          '<p>Then paste the secret and press Enter. Press Ctrl+Z and Enter on Windows, or Ctrl+D on Linux and macOS.</p>'
          : '<p>Saved. The gateway picks it up by itself.</p>') +
        '<p role="status">Waiting for the gateway to report it.</p>', 'Check now');
    } else {
      var actions = d.kind === 'mcp' ? words(d.tools).filter(function (t) { return t !== '*'; }).map(function (t) { return 'mcp:' + t; }) : Object.keys(d.actions);
      form('Ready', '<p>' + esc(d.name) + ' is ready. ' + esc(d.access) + '</p><h3>Check a call</h3><p>This checks the rules. It does not call the API.</p>' + [
        { id: 'agent', label: 'Agent', required: true },
        { id: 'action', label: 'Action', value: actions[0] },
        { id: 'at', label: 'Resource', value: d.kind === 'mcp' ? d.resource : resourceFor((d.actions[actions[0]] || ['GET /'])[0]) },
        { id: 'fields', label: 'Fields, as JSON', value: '{}' }
      ].map(ui.field).join('') + '<p id="checkResult" role="status">' + (d.result || '') + '</p>', 'Check a call');
    }
  }

  // section reads one settings section and stops if a file still sets it.
  function section(name, label) {
    return shell.getJSON('/api/v1/setup/' + name).then(function (view) {
      if (view.source === 'file') throw new Error(label + ' are set by a file. Bring them into the console first (Setup). Nothing was saved.');
      return view;
    });
  }

  function put(name, view, data) {
    return shell.apiFetch('/api/v1/setup/' + name, {
      method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ expected_version: view.version, data: data })
    });
  }

  function saveAPI(values) {
    var answers = {};
    Object.keys(draft.actions).forEach(function (action, i) {
      answers[action] = { who: values['who' + i], field: values['field' + i], max: values['max' + i], ask: values['ask' + i] };
    });
    var access = accessRules(draft.actions, answers);
    var api = { gateway: draft.gateway, name: draft.name, url: draft.url, secret_name: draft.secret_name, actions: draft.actions };
    if (draft.token_header) api.token_header = draft.token_header;
    if (Object.keys(access.fields).length) api.fields = access.fields;
    // Every section is read before the first save, so a file in the way changes nothing.
    return Promise.all([
      section('apis', 'The APIs'),
      access.calls.length ? section('call_rules', 'Call limits') : null,
      shell.getJSON('/api/v1/admin/policy/settings')
    ]).then(function (got) {
      var apis = got[0], calls = got[1], rules = (got[2] || {}).grant_rules || { enforce: false, rules: [] };
      draft.access = !rules.enforce ? 'Grant rules are off, so any approved agent may use it.'
        : access.grants.length ? 'The access rules last 12 months.' : 'No agent may use it yet. Add a grant rule.';
      // The limit is saved before the API, so the API is never served without it.
      var first = Promise.resolve();
      if (calls) {
        var list = ((calls.data || {}).rules || []).slice();
        var had = list.map(function (r) { return JSON.stringify(r); });
        access.calls.forEach(function (r) { if (had.indexOf(JSON.stringify(r)) < 0) list.push(r); });
        first = put('call_rules', calls, { rules: list });
      }
      return first.then(function () {
        var others = ((apis.data || {}).apis || []).filter(function (a) { return a.name !== api.name; });
        return put('apis', apis, { apis: others.concat([api]) });
      }).then(function () {
        if (!access.grants.length) return;
        var next = { enforce: rules.enforce, rules: (rules.rules || []).concat(access.grants) };
        return shell.post('/api/v1/admin/policy/settings', { grant_rules: next });
      });
    });
  }

  function saveMCP(values) {
    draft.tools = values.tools;
    return section('mcp', 'The MCP servers').then(function (view) {
      var data = view.data || {};
      var entry = {
        resource: draft.resource, name: draft.name, backend: draft.url,
        allow: [{ groups: words(values.groups), emails: words(values.emails), tools: words(values.tools) }]
      };
      if (draft.gateway) entry.gateway = draft.gateway;
      data.resources = (data.resources || []).filter(function (r) { return r.resource !== draft.resource; }).concat([entry]);
      draft.access = '';
      return put('mcp', view, data);
    });
  }

  function check(values) {
    var fields;
    try { fields = values.fields ? JSON.parse(values.fields) : {}; } catch (e) { return Promise.reject(new Error('The fields are not JSON.')); }
    return shell.post('/api/v1/setup/check', { agent: values.agent, action: values.action, resource: values.at, fields: fields }).then(function (reply) {
      var said = { allow: 'Allowed', ask: 'A person is asked', refuse: 'Refused' }[reply.decision] || reply.decision;
      draft.result = esc(said + ': ' + (reply.reasons || []).join(' '));
      draw();
    });
  }

  function wait() {
    var at = turn;
    return shell.getJSON('/api/v1/resources').then(function (data) {
      if (at !== turn || draft.step !== 4) return;
      var state = gatewayState(data, draft.gateway, draft.name);
      draft.note = state.problem;
      if (state.ready) draft.step = 5;
      draw();
      if (!state.ready && root.setTimeout) {
        if (timer) root.clearTimeout(timer);
        timer = root.setTimeout(function () { wait().catch(failed); }, 5000);
      }
    });
  }

  // failed keeps what was typed and says why nothing moved on.
  function failed(err) {
    var text = String(err.message).replace(/^HTTP \d+: /, '');
    if (err.status === 409 && text.indexOf('reload') !== -1) text = 'Someone else changed this. Press Save again.';
    var message = box.querySelector && box.querySelector('[id="addMessage"]');
    if (message) message.textContent = text;
    else { draft.note = text; draw(); }
  }

  function submit(event) {
    event.preventDefault();
    var v = ui.readForm(box), d = draft, at = turn;
    d.note = '';
    function then(step) { return function () { if (at === turn) { d.step = step; draw(); } }; }
    function caught(err) { if (at === turn) failed(err); }
    if (d.step === 1) {
      d.kind = v.kind || 'api';
      d.name = v.name; d.url = v.url; d.gateway = v.gateway || ''; d.resource = v.resource || '';
      d.secret_name = v.secret_name || String(v.name).toUpperCase().replace(/[^A-Z0-9]/g, '_') + '_TOKEN';
      if (d.kind === 'mcp' && !d.resource) { d.note = 'Give the address at the gateway.'; return draw(); }
      d.step = d.kind === 'mcp' ? 3 : 2;
      return draw();
    }
    if (d.step === 2) {
      d.openapi = v.openapi; d.typed = v.actions;
      if (v.openapi) {
        return shell.post('/api/v1/setup/apis/preview', { gateway: d.gateway, name: d.name, url: d.url, secret_name: d.secret_name, openapi: v.openapi }).then(function (reply) {
          if (at !== turn) return;
          d.actions = reply.api.actions;
          d.skipped = reply.skipped || [];
          then(3)();
        }).catch(caught);
      }
      try { d.actions = typedActions(v.actions); } catch (e) { return failed(e); }
      d.skipped = [];
      if (!Object.keys(d.actions).length) { d.note = 'Add an OpenAPI file or type one action.'; return draw(); }
      return then(3)();
    }
    if (d.step === 3) {
      return (d.kind === 'mcp' ? saveMCP(v) : saveAPI(v)).then(function () {
        if (at !== turn) return;
        then(4)();
      }).catch(caught);
    }
    if (d.step === 4) return wait().catch(caught);
    return check(v).catch(caught);
  }

  function mount(host) {
    shell = host;
    box = shell.$('addApiBody');
    if (!box) return;
    draft = fresh();
    box.addEventListener('submit', submit);
    box.addEventListener('click', function (e) {
      var b = e.target.closest('button');
      if (b && b.dataset.action === 'restart') { stop(); draft = fresh(); draw(); }
    });
    box.addEventListener('change', function (e) {
      var file = e.target.id === 'file' && e.target.files && e.target.files[0];
      if (!file) return;
      if (file.size > 1 << 20) { failed(new Error('The file is larger than 1 MB.')); return; }
      file.text().then(function (text) {
        var area = box.querySelector('[id="openapi"]');
        if (area) area.value = text;
      });
    });
    shell.register('setup/add-api', {
      show: function () { draw(); if (draft.step === 4) wait().catch(failed); },
      hide: stop,
      reset: function () { stop(); draft = fresh(); box.innerHTML = ''; }
    });
  }

  var api = { mount: mount, resourceFor: resourceFor, typedActions: typedActions, accessRules: accessRules, gatewayState: gatewayState };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.BapAddApi = api;
})(this);
