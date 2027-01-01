// Freeze: stop every agent at once, and let them run again. A read that failed says so: it is never
// drawn as "not frozen".
(function (root) {
  'use strict';

  function freeze(revocations, admin) {
    if (!revocations || typeof revocations.kill_switch !== 'boolean') return '<p class="notice">The freeze state could not be read.</p>';
    if (revocations.kill_switch) {
      return '<p class="notice"><strong>All agents are frozen.</strong></p>' +
        (admin ? '<button type="button" class="btn" data-unfreeze="1">Unfreeze all agents</button>' : '');
    }
    return '<p>No fleet freeze is on. Workstation and session freezes are separate.</p>' + (admin
      ? '<p>Every agent on every machine stops. New grants are refused until you unfreeze.</p>' +
        '<div class="form-row"><label for="freezeReason">Why are you freezing?</label><input id="freezeReason" autocomplete="off"></div>' +
        '<div class="form-row"><label for="freezeWord">Type FREEZE to go ahead</label><input id="freezeWord" autocomplete="off"></div>' +
        '<button type="button" class="btn btn-danger" id="freezeGo" data-freeze="1" disabled>Freeze all agents</button>'
      : '');
  }

  function load(shell) {
    var at = shell.epoch();
    var draw = function (data) { if (shell.epoch() === at) shell.$('homeFreeze').innerHTML = freeze(data, shell.role() === 'admin'); };
    return shell.getJSON('/api/v1/control/revocations').then(draw, function () { draw(null); });
  }

  function setFreeze(shell, enabled, reason) {
    if (!enabled && !shell.confirm('Unfreeze all agents? Workstation and session freezes will remain in effect.')) return Promise.resolve();
    return shell.post('/api/v1/control/kill-switch', { enabled: enabled, reason: reason || (enabled ? 'Fleet freeze from the console' : 'Fleet restored from the console') })
      .catch(function (err) { shell.say((enabled ? 'The freeze did not go through: ' : 'Unfreeze failed: ') + err.message); })
      .then(function () { return load(shell); });
  }

  function mount(shell) {
    var box = shell.$('homeFreeze');
    function value(id) { return String((shell.$(id) || {}).value || '').trim(); }
    box.addEventListener('input', function () {
      var go = shell.$('freezeGo');
      if (go) go.disabled = value('freezeWord').toUpperCase() !== 'FREEZE' || !value('freezeReason');
    });
    box.addEventListener('click', function (e) {
      var b = e.target.closest('button');
      if (!b || b.disabled) return;
      if (b.dataset.freeze) setFreeze(shell, true, value('freezeReason'));
      else if (b.dataset.unfreeze) setFreeze(shell, false);
    });
    shell.register('freeze', { show: function () { load(shell); }, reset: function () { box.innerHTML = ''; } });
  }

  var api = { freeze: freeze, setFreeze: setFreeze, mount: mount };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.BapFreeze = api;
})(this);
