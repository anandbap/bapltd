// Which pages each role has. This only tidies the screen: the control plane is what refuses the data.
(function (root) {
  'use strict';

  // [hash, menu, title, roles]: A administrator, V viewer, E Enclave role. The order is the menu's.
  var PAGES = [
    ['home', 'Home', 'Home', 'AV'],
    ['freeze', 'Home', 'Freeze', 'AV'],
    ['inbox', 'Inbox', 'Inbox', 'AV'],
    ['setup/add-api', 'Setup', 'Add an API', 'A'],
    ['setup/limits', 'Setup', 'Call limits', 'A'],
    ['setup/tasks', 'Setup', 'Tasks', 'A'],
    ['setup/gateways', 'Setup', 'Gateways', 'A'],
    ['setup/mcp', 'Setup', 'MCP servers', 'A'],
    ['setup/agents', 'Setup', 'Approved agents', 'A'],
    ['setup/places', 'Setup', 'Trusted places', 'A'],
    ['assurance', 'Security Assurance', 'Security Assurance', 'AV'],
    ['activity', 'Activity', 'Calls', 'AV'],
    ['activity/sessions', 'Activity', 'Sessions', 'AV'],
    ['activity/review', 'Activity', 'Review', 'AV'],
    ['activity/events', 'Activity', 'Security and admin events', 'A'],
    ['agents/programs', 'Agents', 'Programs', 'A'],
    ['agents/instances', 'Agents', 'Instances', 'A'],
    ['agents/machines', 'Agents', 'Machines', 'AV'],
    ['agents/discovery', 'Agents', 'Discovery', 'A'],
    ['resources/apis', 'Resources', 'APIs', 'AV'],
    ['resources/databases', 'Resources', 'Databases', 'AV'],
    ['resources/mcp', 'Resources', 'MCP servers', 'A'],
    ['resources/credentials', 'Resources', 'Credentials', 'AV'],
    ['access/grants', 'Access', 'Grants', 'AV'],
    ['access/delegation', 'Access', 'Delegation', 'AV'],
    ['access', 'Access', 'Requests', 'A'],
    ['access/approvals', 'Access', 'Approval inbox', 'A'],
    ['access/tokens', 'Access', 'Tokens', 'A'],
    ['policies/roles', 'Policies', 'Roles', 'A'],
    ['policies/rules', 'Policies', 'Rules', 'A'],
    ['policies/cedar', 'Policies', 'Cedar and grant rules', 'A'],
    ['policies/layers', 'Policies', 'Layers', 'AVE'],
    ['settings/health', 'Settings', 'Health', 'AV'],
    ['settings/enrollment', 'Settings', 'Enrollment', 'A'],
    ['settings/passkeys', 'Settings', 'Passkeys', 'A'],
    ['settings/network', 'Settings', 'Trusted network', 'A'],
    ['settings/platform', 'Settings', 'Platform', 'A']
  ];
  var LETTER = { admin: 'A', viewer: 'V', enclave: 'E' };
  var ROLES = { 'realm-admin': 'admin', 'realm-viewer': 'viewer', 'enclave-admin': 'enclave', 'enclave-viewer': 'enclave' };

  // role reads the /admin/me answer. Anything it does not know is signed out.
  function role(me) { return (me && ROLES[me.role]) || ''; }

  function pages(who) {
    var letter = LETTER[who];
    return PAGES.filter(function (p) { return letter && p[3].indexOf(letter) !== -1; })
      .map(function (p) { return { hash: p[0], menu: p[1], title: p[2] }; });
  }

  // resolve is the page to show for an address: the one asked for when the role has it.
  function resolve(hash, who) {
    var asked = String(hash || '').replace(/^#/, ''), list = pages(who);
    if (asked === 'agents') asked = 'agents/programs'; // where the old /agents page now lives
    if (asked.indexOf('inbox/') === 0) asked = 'inbox'; // a link to one item
    if (list.some(function (p) { return p.hash === asked; })) return asked;
    return list.length ? list[0].hash : '';
  }

  var api = { role: role, pages: pages, resolve: resolve };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.BapNav = api;
})(this);
