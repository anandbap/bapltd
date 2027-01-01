// Run with: node tests/test_console_ui.cjs (no packages required).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const web = path.join(__dirname, '../bap-controlplane/internal/dashboardui/web');
const ui = require(path.join(web, 'ui.js'));

function element(parts = {}) {
  return {
    innerHTML: '', textContent: '', hidden: false, attributes: {},
    setAttribute(name, value) { this.attributes[name] = String(value); },
    getAttribute(name) { return name in this.attributes ? this.attributes[name] : null; },
    removeAttribute(name) { delete this.attributes[name]; },
    querySelector(selector) { return parts[selector] || null; },
    querySelectorAll() { return []; },
  };
}

assert.equal(ui.esc('<img>'), '&lt;img&gt;');
assert.equal(ui.esc(null), '');

const loading = element();
ui.loading(loading);
assert.ok(loading.innerHTML.includes('Loading'));

const none = element();
ui.table(none, [{ key: 'name', label: 'Name' }], []);
assert.ok(none.innerHTML.includes('class="empty"') && !none.innerHTML.includes('<table'), 'no rows shows the empty state');

const some = element();
ui.table(some, [{ key: 'name', label: 'Name' }], [{ name: '<b>x</b>' }]);
assert.ok(some.innerHTML.includes('&lt;b&gt;x&lt;/b&gt;') && !some.innerHTML.includes('<b>'), 'a value shows as text');

let added = 0;
const addButton = {};
const first = element({ button: addButton });
ui.empty(first, 'No APIs yet.', 'Add an API', () => { added++; });
assert.ok(first.innerHTML.includes('Add an API'));
addButton.onclick();
assert.equal(added, 1);

let retried = 0;
const retryButton = {};
const broken = element({ button: retryButton });
ui.failed(broken, '<it broke>', () => { retried++; });
assert.ok(broken.innerHTML.includes('Try again') && broken.innerHTML.includes('&lt;it broke&gt;'));
retryButton.onclick();
assert.equal(retried, 1);

const html = ui.field({ id: 'max', label: 'Limit', hint: 'Largest amount.', type: 'number', value: '5"', required: true });
assert.ok(html.includes('<label for="max">Limit</label>'));
assert.ok(html.includes('id="max"') && html.includes('aria-describedby="max-hint"') && html.includes('id="max-hint"'));
assert.ok(html.includes('value="5&quot;"') && html.includes(' required'));
assert.ok(ui.field({ id: 'kind', label: 'Kind', type: 'select', options: ['a', { value: 'b', label: 'Bee' }], value: 'b' })
  .includes('<option value="b" selected>Bee</option>'));

const input = element(), error = element();
input.setAttribute('aria-describedby', 'max-hint');
const form = element({ '[id="max"]': input, '[id="max-error"]': error });
ui.fieldErrors(form, { max: 'Use a number.' });
assert.equal(input.getAttribute('aria-invalid'), 'true');
assert.equal(input.getAttribute('aria-describedby'), 'max-hint max-error');
assert.equal(error.textContent, 'Use a number.');
assert.equal(error.hidden, false);

const values = element();
values.querySelectorAll = () => [
  { name: 'a', type: 'text', value: ' x ' },
  { id: 'b', type: 'checkbox', checked: true, value: 'on' },
];
assert.deepEqual(ui.readForm(values), { a: 'x', b: true });

// The console has one stylesheet and one name.
const page = fs.readFileSync(path.join(web, 'v4.html'), 'utf8');
assert.ok(page.includes('/dashboard/console.css') && !page.includes('<style'), 'the styles are in console.css');
assert.ok(page.includes('/dashboard/ui.js') && page.includes('/dashboard/logo.svg'));
const css = fs.readFileSync(path.join(web, 'console.css'), 'utf8');
for (const name of ['.btn', '.btn-primary', '.btn-danger', '.card', '.table', '.form-row', '.badge', '.empty', '.banner', '.side']) {
  assert.ok(css.includes(name), name + ' is not styled');
}
