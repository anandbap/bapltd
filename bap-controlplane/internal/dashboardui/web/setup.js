// The Setup pages: call limits, tasks, gateways, MCP servers and approved agents. Each is a list in
// one settings section, saved whole with the version it was read at.
(function (root) {
  'use strict';
  var ui = typeof module !== 'undefined' && module.exports ? require('./ui.js') : root.BapUI;
  var BASE = '/api/v1/setup/';

  function words(text) { return String(text || '').split(/[,\n]/).map(function (w) { return w.trim(); }).filter(Boolean); }
  function lines(text) { return String(text || '').split('\n').map(function (w) { return w.trim(); }).filter(Boolean); }
  function copy(value) { return JSON.parse(JSON.stringify(value || {})); }

  // limitToRule turns the form into a call rule. Fields the form does not show are kept from was.
  function limitToRule(form, was) {
    var rule = { action: form.action };
    if (form.resource) rule.resource = form.resource;
    var fields = copy(was && was.fields);
    var first = Object.keys(fields)[0];
    if (first !== undefined) delete fields[first];
    if (form.field) {
      var max = String(form.max || '').trim();
      if (max) {
        var n = Number(max);
        // A number is sent as typed when the browser would spell it another way.
        fields[form.field] = { type: 'number', max: String(n) === max ? n : max };
      } else {
        var allowed = words(form.allowed);
        fields[form.field] = allowed.length ? { type: 'string', allowed: allowed } : { type: 'string' };
      }
    }
    if (Object.keys(fields).length) rule.fields = fields;
    ['approve_each_time', 'other_person', 'key_bound_only'].forEach(function (key) { if (form[key]) rule[key] = true; });
    return rule;
  }

  function ruleToSentence(rule) {
    var head = rule.action + (rule.resource ? ' on ' + rule.resource : '');
    var said = Object.keys(rule.fields || {}).map(function (name) {
      var f = rule.fields[name];
      if (f.type === 'number') return name + ' is at most ' + f.max;
      if (f.allowed && f.allowed.length) return name + ' is one of ' + f.allowed.join(', ');
      return name + ' is text';
    });
    if (rule.approve_each_time) said.push('a person approves each time');
    if (rule.other_person) said.push('the approver is another person');
    if (rule.key_bound_only) said.push('only agents with their own key');
    return head + ': ' + (said.join('; ') || 'no limits') + '.';
  }

  // Each page: its section, and the lists it holds. fields draws the form; build reads it back.
  var PAGES = {
    'setup/limits': { section: 'call_rules', intro: 'What a call may ask for.', lists: [{
      key: 'rules', title: 'Call limits', add: 'Add a limit', empty: 'No call limits yet.',
      columns: [{ label: 'Limit', text: ruleToSentence }],
      fields: function (r) {
        var name = Object.keys(r.fields || {})[0] || '', f = (r.fields || {})[name] || {};
        return [
          { id: 'action', label: 'Action', value: r.action, required: true },
          { id: 'resource', label: 'Resource', value: r.resource, hint: 'Leave empty for any. * is one path part.' },
          { id: 'field', label: 'Field to limit', value: name },
          { id: 'max', label: 'Largest number', value: f.max },
          { id: 'allowed', label: 'Or allowed values', value: (f.allowed || []).join(', ') },
          { id: 'approve_each_time', label: 'A person approves each time', type: 'checkbox', value: r.approve_each_time },
          { id: 'other_person', label: 'The approver must be another person', type: 'checkbox', value: r.other_person },
          { id: 'key_bound_only', label: 'Only agents with their own key', type: 'checkbox', value: r.key_bound_only }
        ];
      },
      build: limitToRule
    }] },
    'setup/tasks': { section: 'tasks', intro: 'Whether every call needs a task.', single: {
      text: function (d) { return d.required ? 'Every call needs a task.' : 'Calls do not need a task.'; },
      fields: function (d) { return [{ id: 'required', label: 'Every call needs a task', type: 'checkbox', value: d.required }]; },
      build: function (v) { return { required: !!v.required }; }
    } },
    'setup/gateways': { section: 'gateways', intro: 'Each gateway has its own key. Adding one stops the shared gateway token.', lists: [{
      key: 'gateways', title: 'Gateways', add: 'Add a gateway', empty: 'No gateways yet.', newKey: true,
      columns: [
        { label: 'Name', text: function (g) { return g.id; } },
        { label: 'Serves', text: function (g) { return (g.resources || []).join(', '); } },
        { label: 'State', text: function (g) { return g.revoked ? 'Revoked' : 'On'; } }
      ],
      fields: function (g) {
        var out = [{ id: 'resources', label: 'Resources it serves', type: 'textarea', value: (g.resources || []).join('\n'), hint: 'One on each line.' }];
        if (!g.id) out.unshift({ id: 'id', label: 'Name', required: true });
        return out;
      },
      build: function (v, was) { var g = copy(was); g.resources = lines(v.resources); return g; }
    }] },
    'setup/mcp': { section: 'mcp', intro: 'The MCP servers people sign in to, and the apps that may ask.', lists: [{
      key: 'resources', title: 'MCP servers', add: 'Add an MCP server', empty: 'No MCP servers yet.',
      columns: [
        { label: 'Name', text: function (r) { return r.name || r.resource; } },
        { label: 'Address', text: function (r) { return r.resource; } },
        { label: 'Who', text: function (r) {
          return (r.allow || []).map(function (a) { return (a.groups || []).concat(a.emails || []).join(', ') + ' may use ' + (a.tools || []).join(', '); }).join('; ');
        } }
      ],
      fields: function (r) {
        var a = (r.allow || [])[0] || {};
        return [
          { id: 'resource', label: 'Address at the gateway', value: r.resource, required: true },
          { id: 'name', label: 'Name', value: r.name },
          { id: 'token_minutes', label: 'Minutes a sign-in lasts', value: r.token_minutes, type: 'number' },
          { id: 'groups', label: 'Groups that may use it', value: (a.groups || []).join(', ') },
          { id: 'emails', label: 'People that may use it', value: (a.emails || []).join(', ') },
          { id: 'tools', label: 'Tools they may call', value: (a.tools || []).join(', '), hint: '* is every tool.' }
        ];
      },
      build: function (v, was) {
        var r = copy(was), rest = (r.allow || []).slice(1);
        r.resource = v.resource;
        r.name = v.name || '';
        r.token_minutes = Number(v.token_minutes) || 0;
        r.allow = [{ groups: words(v.groups), emails: words(v.emails), tools: words(v.tools) }].concat(rest);
        return r;
      }
    }, {
      key: 'clients', title: 'Apps that may sign in', add: 'Add an app', empty: 'No apps yet.',
      columns: [
        { label: 'Name', text: function (c) { return c.client_name; } },
        { label: 'ID', text: function (c) { return c.client_id; } }
      ],
      fields: function (c) {
        return [
          { id: 'client_id', label: 'ID', value: c.client_id, required: true },
          { id: 'client_name', label: 'Name', value: c.client_name, required: true },
          { id: 'redirect_uris', label: 'Redirect addresses', type: 'textarea', value: (c.redirect_uris || []).join('\n'), hint: 'One on each line.' }
        ];
      },
      build: function (v) { return { client_id: v.client_id, client_name: v.client_name, redirect_uris: lines(v.redirect_uris) }; }
    }] },
    'setup/agents': { section: 'agents', intro: 'Agents you have approved. Discovery flags the rest.', lists: [{
      key: 'approved', title: 'Approved agents', add: 'Add an approved agent', empty: 'No approved agents yet.',
      columns: [
        { label: 'Name', text: function (a) { return a.name; } },
        { label: 'Kind', text: function (a) { return a.kind; } },
        { label: 'Signature', text: function (a) { return a.signature || ''; } }
      ],
      fields: function (a) {
        return [
          { id: 'name', label: 'Name', value: a.name },
          { id: 'kind', label: 'Kind', value: a.kind, required: true, hint: 'As Discovery shows it, such as mcp_config.' },
          { id: 'signature', label: 'Signature', value: a.signature, hint: 'Optional. It must then match exactly.' }
        ];
      },
      build: function (v) {
        var a = { name: v.name || '', kind: v.kind };
        if (v.signature) a.signature = v.signature;
        return a;
      }
    }] },
    // Saved on its own route, as one list of folders.
    'setup/places': { url: '/api/v1/admin/trusted-places', intro: 'Approved code in these folders gets an enterprise identity. Use folders that people cannot change.', single: {
      text: function (d) {
        var places = d.places || [];
        return places.length ? places.join(', ') : 'No places set. Every program has a local identity.';
      },
      fields: function (d) { return [{ id: 'places', label: 'Folders', type: 'textarea', value: (d.places || []).join('\n'), hint: 'One folder on each line.' }]; },
      build: function (v) { return { places: lines(v.places) }; }
    } }
  };

  var shell, body, page = null, view = null, editing = null, turn = 0;

  function data() { return copy(view && view.data); }
  function rows(list) { return data()[list.key] || []; }
  function listByKey(key) { return (page.lists || []).filter(function (l) { return l.key === key; })[0]; }
  function button(action, label, extra, cls) {
    return '<button type="button" class="btn' + (cls ? ' ' + cls : '') + '" data-action="' + action + '"' + (extra || '') + '>' + ui.esc(label) + '</button>';
  }

  function formHTML(fields) {
    return '<form class="card">' + fields.map(ui.field).join('') +
      '<p class="field-error" id="setupMessage" role="alert"></p>' +
      '<button type="submit" class="btn btn-primary">Save</button> ' + button('cancel', 'Cancel') + ' ' + button('reload', 'Reload') + '</form>';
  }

  function draw() {
    var locked = view.source === 'file', off = locked ? ' disabled' : '';
    var html = '<p>' + ui.esc(page.intro) + '</p>';
    if (view.error) html += '<div class="banner" role="alert">This setting has a problem: ' + ui.esc(view.error) + '</div>';
    if (locked) {
      html += '<div class="banner">This is set by ' + ui.esc(view.path) + '. You can read it here. ' +
        button('import', 'Bring these settings into the console') + '</div>';
    }
    if (page.single) {
      html += '<p>' + ui.esc(page.single.text(data())) + '</p>' + button('edit', 'Change', off);
      if (editing) html += formHTML(page.single.fields(data()));
    } else {
      page.lists.forEach(function (list) {
        var items = rows(list);
        html += '<h2>' + ui.esc(list.title) + '</h2>';
        if (!items.length) html += '<p class="empty">' + ui.esc(list.empty) + '</p>';
        else {
          html += '<div class="scroll"><table class="table"><thead><tr>' +
            list.columns.map(function (c) { return '<th scope="col">' + ui.esc(c.label) + '</th>'; }).join('') +
            '<th scope="col">Change</th></tr></thead><tbody>' + items.map(function (item, i) {
              var at = ' data-list="' + list.key + '" data-index="' + i + '"' + off;
              var change = button('edit', 'Edit', at) + ' ' + (list.newKey && !item.revoked
                ? button('revoke', 'Revoke', at, 'btn-danger') : button('remove', 'Remove', at, 'btn-danger'));
              return '<tr>' + list.columns.map(function (c) { return '<td>' + ui.esc(c.text(item)) + '</td>'; }).join('') + '<td>' + change + '</td></tr>';
            }).join('') + '</tbody></table></div>';
        }
        html += button('add', list.add, ' data-list="' + list.key + '"' + off, 'btn-primary');
        if (editing && editing.list === list.key) html += formHTML(list.fields(editing.index < 0 ? {} : items[editing.index]));
      });
    }
    body.innerHTML = html;
  }

  function load() {
    var at = ++turn;
    editing = null;
    ui.loading(body);
    var own = page.url;
    return shell.getJSON(own || BASE + page.section).then(function (next) {
      if (at !== turn) return;
      view = own ? { data: next } : next;
      draw();
    }).catch(function (err) {
      if (at === turn) ui.failed(body, 'These settings could not be read: ' + err.message, load);
    });
  }

  function send(method, url, payload) {
    var options = { method: method, headers: { 'Content-Type': 'application/json' } };
    if (payload !== undefined) options.body = JSON.stringify(payload);
    return shell.apiFetch(url, options).then(function (r) { return r.json(); });
  }

  // refused says why a change did not happen. What was typed stays on the screen.
  function refused(err) {
    var text = String(err.message).replace(/^HTTP \d+: /, '');
    if (err.status === 409 && text.indexOf('reload') !== -1) text = 'Someone else changed this. Reload to see it.';
    var message = editing && body.querySelector('[id="setupMessage"]');
    if (message) message.textContent = text;
    else shell.say(text);
  }

  // change sends one request and then shows what the control plane now holds.
  function change(request, then) {
    var at = turn;
    return request.then(function (reply) {
      if (at !== turn) return;
      then(reply);
    }).catch(function (err) { if (at === turn) refused(err); });
  }

  function shown(next) { view = next; editing = null; draw(); }

  function save(next) {
    if (page.url) return change(send('POST', page.url, next), function (reply) { shown({ data: reply }); });
    change(send('PUT', BASE + page.section, { expected_version: view.version, data: next }), shown);
  }

  function showKey(reply) {
    editing = null;
    body.innerHTML = '<div class="card"><p>The key for ' + ui.esc(reply.id) + ':</p><pre>' + ui.esc(reply.key) + '</pre>' +
      '<p>You cannot see this key again.</p>' + button('copy', 'Copy', '', 'btn-primary') + ' ' + button('reload', 'Done') + '</div>';
    body.newKey = reply.key;
  }

  function submit(event) {
    event.preventDefault();
    if (!page || !editing) return;
    var values = ui.readForm(body);
    if (page.single) return save(page.single.build(values));
    var list = listByKey(editing.list), items = rows(list), next = data();
    if (list.newKey && editing.index < 0) {
      return change(send('POST', BASE + 'gateways/keys', { id: values.id, resources: lines(values.resources) }), showKey);
    }
    var item = list.build(values, items[editing.index]);
    if (editing.index < 0) items.push(item);
    else items[editing.index] = item;
    next[list.key] = items;
    save(next);
  }

  function click(event) {
    var pressed = event.target.closest('button');
    if (!page || !pressed || pressed.disabled) return;
    var action = pressed.dataset.action, key = pressed.dataset.list, index = Number(pressed.dataset.index);
    if (action === 'add') { editing = { list: key, index: -1 }; draw(); }
    else if (action === 'edit') { editing = { list: key, index: index }; draw(); }
    else if (action === 'cancel') { editing = null; draw(); }
    else if (action === 'reload') { body.newKey = ''; load(); }
    else if (action === 'copy') root.navigator && root.navigator.clipboard.writeText(body.newKey);
    else if (action === 'import') change(send('POST', BASE + page.section + '/import'), shown);
    else if (action === 'revoke') {
      var id = rows(listByKey(key))[index].id;
      if (shell.confirm('Revoke ' + id + '? It is refused at once.')) {
        change(send('POST', BASE + 'gateways/' + encodeURIComponent(id) + '/revoke'), load);
      }
    } else if (action === 'remove') {
      if (!shell.confirm('Remove this? The change takes effect at once.')) return;
      var next = data();
      next[key].splice(index, 1);
      editing = null;
      save(next);
    }
  }

  function mount(host) {
    shell = host;
    body = shell.$('setupBody');
    body.addEventListener('click', click);
    body.addEventListener('submit', submit);
    Object.keys(PAGES).forEach(function (hash) {
      shell.register(hash, {
        show: function () { page = PAGES[hash]; view = null; load(); },
        hide: function () { turn++; page = null; },
        reset: function () { turn++; view = null; editing = null; body.newKey = ''; body.innerHTML = ''; }
      });
    });
  }

  var api = { mount: mount, limitToRule: limitToRule, ruleToSentence: ruleToSentence };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.BapSetup = api;
})(this);
