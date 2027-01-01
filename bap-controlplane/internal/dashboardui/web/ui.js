// The parts every console page is drawn with: loading, empty and error states, tables and form rows.
(function (root) {
  'use strict';

  function esc(text) {
    return String(text == null ? '' : text).replace(/[&<>"']/g, function (c) {
      return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
    });
  }

  function wire(el, onClick) {
    var button = onClick && el.querySelector('button');
    if (button) button.onclick = onClick;
  }

  function loading(el) { el.innerHTML = '<p class="empty" role="status">Loading…</p>'; }

  function empty(el, title, actionLabel, onAction) {
    el.innerHTML = '<div class="empty"><p>' + esc(title) + '</p>' +
      (actionLabel ? '<button type="button" class="btn btn-primary">' + esc(actionLabel) + '</button>' : '') + '</div>';
    wire(el, actionLabel ? onAction : null);
  }

  function failed(el, message, onRetry) {
    el.innerHTML = '<div class="banner" role="alert"><p>' + esc(message) + '</p><button type="button" class="btn">Try again</button></div>';
    wire(el, onRetry);
  }

  // table draws rows. A column's html function returns markup it has already escaped.
  function table(el, columns, rows, emptyTitle) {
    if (!rows || !rows.length) return empty(el, emptyTitle || 'Nothing here yet.');
    var head = columns.map(function (c) { return '<th scope="col">' + esc(c.label) + '</th>'; }).join('');
    var body = rows.map(function (row) {
      return '<tr>' + columns.map(function (c) {
        return '<td>' + (c.html ? c.html(row) : esc(row[c.key])) + '</td>';
      }).join('') + '</tr>';
    }).join('');
    el.innerHTML = '<div class="scroll"><table class="table"><thead><tr>' + head + '</tr></thead><tbody>' + body + '</tbody></table></div>';
  }

  function field(spec) {
    var id = esc(spec.id), type = spec.type || 'text', value = spec.value == null ? '' : spec.value;
    var attrs = ' id="' + id + '" name="' + id + '"' + (spec.hint ? ' aria-describedby="' + id + '-hint"' : '') +
      (spec.required ? ' required' : '');
    var control;
    if (type === 'select') {
      control = '<select' + attrs + '>' + (spec.options || []).map(function (o) {
        var v = typeof o === 'object' ? o.value : o, label = typeof o === 'object' ? o.label : o;
        return '<option value="' + esc(v) + '"' + (String(v) === String(value) ? ' selected' : '') + '>' + esc(label) + '</option>';
      }).join('') + '</select>';
    } else if (type === 'textarea') {
      control = '<textarea rows="6"' + attrs + '>' + esc(value) + '</textarea>';
    } else if (type === 'checkbox') {
      control = '<input type="checkbox"' + attrs + (value ? ' checked' : '') + '>';
    } else {
      control = '<input type="' + esc(type) + '"' + attrs + ' value="' + esc(value) + '" autocomplete="off">';
    }
    return '<div class="form-row"><label for="' + id + '">' + esc(spec.label) + '</label>' + control +
      (spec.hint ? '<span class="hint" id="' + id + '-hint">' + esc(spec.hint) + '</span>' : '') +
      '<span class="field-error" id="' + id + '-error" hidden></span></div>';
  }

  function readForm(el) {
    var out = {};
    Array.prototype.forEach.call(el.querySelectorAll('input, select, textarea'), function (c) {
      var name = c.name || c.id;
      if (!name) return;
      out[name] = c.type === 'checkbox' ? !!c.checked : String(c.value).trim();
    });
    return out;
  }

  function fieldErrors(el, errors) {
    Array.prototype.forEach.call(el.querySelectorAll('[aria-invalid]'), function (c) { c.removeAttribute('aria-invalid'); });
    Array.prototype.forEach.call(el.querySelectorAll('.field-error'), function (c) { c.textContent = ''; c.hidden = true; });
    Object.keys(errors || {}).forEach(function (id) {
      var control = el.querySelector('[id="' + id + '"]'), message = el.querySelector('[id="' + id + '-error"]');
      if (!control) return;
      control.setAttribute('aria-invalid', 'true');
      if (!message) return;
      message.textContent = errors[id];
      message.hidden = false;
      var described = (control.getAttribute('aria-describedby') || '').split(' ').filter(Boolean);
      if (described.indexOf(id + '-error') === -1) described.push(id + '-error');
      control.setAttribute('aria-describedby', described.join(' '));
    });
  }

  var api = { esc: esc, loading: loading, empty: empty, failed: failed, table: table, field: field, readForm: readForm, fieldErrors: fieldErrors };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.BapUI = api;
})(this);
