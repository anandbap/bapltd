// The Policy layers view: the Realm and its Enclaves, the level each control has at a node and who set
// it, the exceptions in force, and what a change would do. It reads only; nothing here saves.
(function (root) {
  'use strict';
  var deps, visible = false, epoch = 0, tree = null, selected = '', levels = [];
  var $ = function (id) { return document.getElementById(id); };
  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]; }); }
  function status(id, text) { $(id).textContent = text; }
  // The controls no level can be set on.
  var fixed = ['credentials', 'policy-files'];
  var sources = {realm: 'Realm', enclave: 'Enclave', exception: 'Exception', floor: 'Fixed by BAP', frozen: 'Kill switch'};

  function ask(body) {
    return deps.apiFetch('/api/v1/tenancy/what-if', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)})
      .then(function (r) { return r.json(); });
  }
  function nodes() { return tree ? [tree.realm].concat(tree.enclaves || []) : []; }
  function nodeName(id) {
    var n = nodes().filter(function (x) { return x.id === id; })[0];
    return n ? (n.name || n.id) : id;
  }
  function source(d) {
    var text = sources[d.source] || d.source;
    if (d.node) text += ' (' + nodeName(d.node) + (d.version ? ', version ' + d.version : '') + ')';
    if (d.exception_id) text += ' ' + d.exception_id;
    return text;
  }
  function table(heads, rows) {
    return '<table class="cov"><thead><tr>' + heads.map(function (h) { return '<th>' + h + '</th>'; }).join('') +
      '</tr></thead><tbody>' + rows.join('') + '</tbody></table>';
  }
  function cells(values) { return '<tr>' + values.map(function (v) { return '<td>' + esc(v) + '</td>'; }).join('') + '</tr>'; }

  function renderTree() {
    var item = function (n, label, child) {
      return '<li style="list-style:none;margin:4px 0' + (child ? ' 0 18px' : '') + '"><button class="btn" type="button" data-node="' + esc(n.id) + '" aria-pressed="' + (n.id === selected) + '"' +
        (n.id === selected ? ' style="border-color:var(--accent);font-weight:700"' : '') + '>' + esc(label) + '</button></li>';
    };
    $('layTree').innerHTML = item(tree.realm, 'Realm' + (tree.realm.name ? ': ' + tree.realm.name : '')) +
      (tree.enclaves || []).map(function (n) { return item(n, n.name || n.id, true); }).join('') +
      ((tree.enclaves || []).length ? '' : '<li style="list-style:none;margin-left:18px">No Enclaves yet.</li>');
  }

  // Exceptions live in the Realm layer. A machine's Enclave is not listed here, so machine exceptions
  // show under every node.
  function renderExceptions(all) {
    var now = Date.now(), realm = tree.realm.id;
    var shown = (all || []).filter(function (x) {
      return new Date(x.expires_at).getTime() > now &&
        (selected === realm || x.target === realm || x.target === selected || x.target.indexOf('machine:') === 0);
    });
    $('layExceptions').innerHTML = shown.length ? table(['Control', 'Level', 'Applies to', 'Ends', 'Reason', 'Granted by'], shown.map(function (x) {
      var target = x.target.indexOf('machine:') === 0 ? 'Machine ' + x.target.slice(8) : nodeName(x.target);
      return cells([x.control, x.level, target, new Date(x.expires_at).toLocaleString(), x.reason, x.granted_by]);
    })) : '<p>No exceptions in force here.</p>';
  }

  function renderWhatIfForm() {
    var isRealm = selected === tree.realm.id;
    $('layControl').innerHTML = levels.filter(function (d) { return fixed.indexOf(d.control) < 0; })
      .map(function (d) { return '<option>' + esc(d.control) + '</option>'; }).join('');
    $('layTarget').innerHTML = (isRealm ? '' : '<option value="node">This Enclave</option>') +
      '<option value="realm">The Realm, as a locked rule</option>';
    levelChoices();
    $('layProposed').innerHTML = '';
    status('layWhatIfStatus', '');
  }
  function levelChoices() {
    var inherit = $('layTarget').value === 'node' ? '<option value="">inherit from the Realm</option>' : '';
    $('layLevel').innerHTML = ['deny', 'passkey', 'typed', 'allow'].map(function (l) { return '<option>' + l + '</option>'; }).join('') + inherit;
  }

  function question() {
    var machine = $('layMachine').value.trim();
    return machine ? {node: selected, machine: machine} : {node: selected};
  }

  function load() {
    if (!visible || !deps.isSignedIn() || !deps.isLive()) return Promise.resolve();
    var run = ++epoch;
    status('layStatus', 'Loading...');
    return deps.getJSON('/api/v1/tenancy').then(function (t) {
      if (run !== epoch) return;
      tree = t;
      // An Enclave role is not shown the other Enclaves, and may not ask about the Realm on its own.
      var allowed = nodes().filter(function (n) { return !deps.enclaveOnly() || n.id !== t.realm.id; });
      if (!allowed.some(function (n) { return n.id === selected; })) selected = allowed.length ? allowed[0].id : '';
      renderTree();
      if (!selected) { status('layStatus', 'There is no Enclave for you to see.'); return; }
      return Promise.all([ask(question()), deps.getJSON('/api/v1/tenancy/layer?node=' + encodeURIComponent(t.realm.id))]).then(function (got) {
        if (run !== epoch) return;
        levels = got[0].decisions || [];
        $('layHeading').textContent = 'Effective levels: ' + nodeName(selected);
        $('layLevels').innerHTML = table(['Control', 'Level', 'Set by', 'What a person can do'], levels.map(function (d) {
          return cells([d.control, d.level, source(d), d.next || '']);
        }));
        renderExceptions(got[1].exceptions);
        renderWhatIfForm();
        status('layStatus', '');
      });
    }).catch(function (err) {
      if (run !== epoch) return;
      // Levels from the node or machine asked about before must not stay on screen as this one's.
      $('layLevels').innerHTML = $('layExceptions').innerHTML = $('layProposed').innerHTML = '';
      status('layStatus', 'Not loaded: ' + err.message);
    });
  }

  function tryChange() {
    if (!selected) return Promise.resolve();
    var run = epoch, control = $('layControl').value, level = $('layLevel').value;
    var body = question(), set = {};
    body.controls = [control];
    if ($('layTarget').value === 'realm') {
      set[control] = {level: level, mode: 'locked'};
      body.change = {node: 'realm', rules: set};
    } else {
      set[control] = level || null;
      body.change = {set: set};
    }
    $('layProposed').innerHTML = '';
    status('layWhatIfStatus', 'Asking...');
    return ask(body).then(function (got) {
      if (run !== epoch) return;
      var was = got.decisions[0], will = got.proposed[0];
      $('layProposed').innerHTML = table(['', 'Level', 'Set by', 'What a person can do'], [
        cells(['Now', was.level, source(was), was.next || '']),
        cells(['With the change', will.level, source(will), will.next || ''])
      ]);
      status('layWhatIfStatus', (was.level === will.level ? 'No change to the level. ' : '') + 'Nothing was saved.');
    }).catch(function (err) { if (run === epoch) status('layWhatIfStatus', err.message); });
  }

  function controls() {
    var on = deps.isSignedIn() && deps.isLive();
    $('layWorkspace').hidden = !on;
    $('layLocked').hidden = on;
  }
  function clear() {
    epoch++; tree = null; selected = ''; levels = [];
    ['layTree', 'layLevels', 'layExceptions', 'layProposed'].forEach(function (id) { $(id).innerHTML = ''; });
    $('layMachine').value = '';
  }

  root.BAPLayers = {
    init: function (d) {
      deps = d;
      $('layTree').addEventListener('click', function (e) {
        var button = e.target.closest('[data-node]');
        if (!button) return;
        selected = button.getAttribute('data-node');
        $('layMachine').value = '';
        load();
      });
      $('layMachineApply').addEventListener('click', load);
      $('layRefresh').addEventListener('click', load);
      $('layTarget').addEventListener('change', levelChoices);
      $('layWhatIf').addEventListener('submit', function (e) { e.preventDefault(); tryChange(); });
      $('layUnlock').addEventListener('click', function (e) { e.stopPropagation(); deps.requireAdminLogin(); });
    },
    show: function () { visible = true; controls(); return load(); },
    hide: function () { visible = false; },
    // Signing out must leave nothing of the last person's view behind.
    authChanged: function () {
      if (!deps) return;
      if (!deps.isSignedIn()) clear();
      controls();
      if (visible) load();
    }
  };
})(typeof window !== 'undefined' ? window : this);
