"use strict";
// Everything an agent can influence (types, actions, resources, reasons) is written with textContent.
const $ = id => document.getElementById(id);
// The v4 console sets window.BapHost and shows these screens inside itself. It owns the menu, the
// sign-in and the address; this script owns the lists and what their buttons do.
const host = window.BapHost || null;
let token = host ? "" : sessionStorage.getItem("bap_admin_token") || "";
let state = null, last = "", drawn = "", timer = null;
let hosts = new Map(), agentsByID = new Map();
// An answer asked for before the host left the page or signed out is dropped.
let generation = 0, hosted = false;

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}
const keyOf = r => JSON.stringify([r.agent_type, r.action, r.resource]);
// months is only there when the admin picked one; without it the rule keeps its expiry.
const plain = r => ({agent_type: r.agent_type, action: r.action, resource: r.resource, months: r.months});

async function api(path, body) {
  const opts = {headers: {"X-BAP-Admin-Token": host ? host.token() : token}, cache: "no-store"};
  if (body !== undefined) {
    opts.method = "POST";
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const resp = await fetch(path, opts);
  const out = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    const err = new Error(out.error || ("HTTP " + resp.status));
    err.status = resp.status;
    throw err;
  }
  return out;
}

function showError(message) {
  $("error").textContent = message;
  $("errorbar").hidden = !message;
}

function signedOut(message) {
  if (host) { hostReset(); host.signedOut(); return; }
  clearInterval(timer);
  token = "";
  sessionStorage.removeItem("bap_admin_token");
  $("enrollresult").replaceChildren(); // the next person to sign in here must not see a code
  $("app").hidden = true;
  $("login").hidden = false;
  $("loginerror").textContent = message || "";
}

// shortcut: the whole overview is fetched and listed in the browser; page on the server if it outgrows
// one response.
let unreachable = false;
async function refresh() {
  const run = generation;
  try {
    const next = await api("/api/v1/admin/agents/overview");
    next.access = (await api("/api/v1/access-requests")).requests;
    next.passkeys = (await api("/api/v1/admin/passkeys")).passkeys;
    if (run !== generation) return;
    if (unreachable) { unreachable = false; showError(""); }
    const text = JSON.stringify(next);
    if (text !== last) { state = next; render(); last = text; }
  } catch (e) {
    if (run !== generation) return;
    if (e.status === 401 || e.status === 403) signedOut("That admin token was not accepted.");
    else { unreachable = true; showError("Cannot reach the control plane: " + e.message); }
  }
}

async function act(fn) {
  showError("");
  try { await fn(); } catch (e) { showError(e.message); }
  last = "";
  if (!host || hosted) refresh();
}

function button(text, cls, fn) {
  const b = el("button", cls, text);
  b.onclick = () => act(fn);
  return b;
}

/* ---- words ---- */
const live = r => new Date(r.until) > new Date();
const SOON = 7 * 24 * 3600 * 1000; // rules can last one month, so a longer warning would flag them at birth
const ending = r => new Date(r.until) - Date.now() < SOON;
const day = t => t ? new Date(t).toLocaleDateString() : "";
const time = t => t ? new Date(t).toLocaleString([], {month: "short", day: "numeric", hour: "2-digit", minute: "2-digit"}) : "";
const basename = path => (path || "").split(/[\\/]/).pop();
const hostName = id => { const name = hosts.get(id); return name ? name + " (" + id + ")" : id || ""; };
const pill = (text, cls) => el("span", "pill " + (cls || ""), text);
const agentOf = id => agentsByID.get(id);
const roleOf = id => (agentOf(id) || {}).agent_type || id;
const machineOf = id => hostName((agentOf(id) || {}).host);

/* ---- programs ---- */
const months = () => Number($("months").value);
const liveRole = name => state.roles.some(r => r.name === name && live(r));

async function decide(q, decision) {
  if (decision !== "approve") return api("/api/v1/admin/agent-approvals", {id: q.id, decision});
  const create = !liveRole(q.name);
  if (create && !confirm("There is no current role " + q.name + ". Create it for " + months() + " month(s), open to any workstation?")) return null;
  const out = await api("/api/v1/admin/agent-approvals", {id: q.id, decision, months: months(), create_role: create});
  if (create) state.roles.push({name: q.name, until: out.until}); // so that a batch asks once per role
  return out;
}

const blockText = what => "Block " + what + "? A block stops the file on every laptop, however it is launched, including entries already approved.";

const programState = q => q.status === "approved" ? (!live(q) ? "expired" : ending(q) ? "expiring" : "approved") : q.status;
const programPill = q => pill(programState(q) === "pending" ? "needs decision" : programState(q),
  {approved: "ok", expiring: "warn", pending: "warn"}[programState(q)] || "no");
const earlier = q => q.replaces && ((state.requests.find(r => r.id === q.replaces) || {}).status || "decided");

function programNotes(q) {
  const notes = [];
  if (q.replaces) notes.push("CHANGED: an earlier version was " + earlier(q));
  if (q.status === "pending" && state.requests.some(r => r.status === "approved" && r.fingerprint === q.fingerprint))
    notes.push("Same file as an approved entry: it asks for a new interpreter or more variables.");
  const trusted = h => state.requests.some(r => r.status === "approved" && live(r) && (r.runtimes || []).includes(h));
  if (q.status === "pending" && (q.runtimes || []).some(h => !trusted(h)))
    notes.push("New interpreter: approving trusts it for all approved scripts.");
  return notes;
}

function runningOn(q) {
  const more = (q.laptops || 0) - (q.hosts || []).length;
  return q.laptops ? (q.hosts || []).map(hostName).join(", ") + (more > 0 ? " and " + more + " more" : "") : "";
}

function programActions(q) {
  const out = [], state_ = programState(q);
  if (q.name && state_ !== "approved")
    out.push(button(q.status === "approved" ? "Renew" : "Approve", "primary", () => decide(q, "approve")));
  // Dismiss drops only this request; Block would also stop what is already approved for the file.
  if (q.status === "pending") out.push(button("Dismiss", "", () => decide(q, "dismiss")));
  if (q.status !== "blocked") out.push(button("Block", "danger", () => confirm(blockText(basename(q.program))) ? decide(q, "block") : null));
  return out;
}

const programDetails = q => [
  ["Path", q.program], ["Role", q.name || "(no role named)"], ["Status", programPill(q)],
  ["Approved until", q.status === "approved" ? day(q.until) : ""],
  ["First asked from", q.host ? hostName(q.host) : "added by an administrator"], ["Asked", time(q.requested_at)],
  ["Running on", runningOn(q)], ["Variables", (q.env || []).join(", ")],
  ["Please note", programNotes(q).join(" ")], ["File hash", el("code", "", q.fingerprint)],
  ["Interpreter hashes", (q.runtimes || []).length ? el("code", "", q.runtimes.join(" ")) : ""],
];

const programText = q => [q.name, q.program, hostName(q.host), ...(q.hosts || []).map(hostName), q.fingerprint, programState(q), ...(q.env || [])].join(" ");

// What an admin has to see before approving, shown under the name while the request waits.
const programNote = q => q.status !== "pending" ? [] :
  [q.program, q.env ? "Variables: " + q.env.join(", ") : "", ...programNotes(q)].filter(Boolean);
const accessNote = q => q.status === "pending" ? ["Purpose (written by the agent): " + q.purpose] : [];

async function bulkPrograms(decision, list) { // list: only what is in the tab on screen
  const chosen = list.filter(q => decision === "block" || q.name);
  if (!chosen.length) return;
  if (!confirm(decision === "block" ? blockText(chosen.length + " file(s)") : "Approve " + chosen.length + " file(s) for " + months() + " month(s)?")) return;
  for (const q of chosen) {
    await decide(q, decision);
    ui("programs").picked.delete(q.id);
  }
}

/* ---- access, agents, roles, rules ---- */
const chosen = new Map(); // what was picked in a row's dropdown, so a refresh keeps it
function picker(key, values, label, text) {
  const s = el("select");
  s.setAttribute("aria-label", label);
  for (const v of values) s.add(new Option(text(v), v));
  if (chosen.has(key) && values.includes(Number(chosen.get(key)))) s.value = chosen.get(key);
  s.onchange = () => chosen.set(key, s.value);
  return s;
}

// An agent that exited can still be decided for: its next run takes the answer. A revoked one cannot.
const waiting = q => q.status === "pending" && ((agentOf(q.instance_id) || {}).status === "active" ||
  (!!q.program_key && (agentOf(q.instance_id) || {}).status === "ended"));
// The server still lists a request as pending after its agent exited only if the next run can take it.
const accessState = q => q.status === "pending" && !waiting(q) ? "agent gone" : q.status === "pending" ? "needs decision" : q.carry && q.status === "active" ? "waiting for next run" : q.status;
const accessPill = q => pill(accessState(q), {active: "ok", "needs decision": "warn", "waiting for next run": "warn", "agent gone": ""}[accessState(q)] ?? "no");
const send = (q, verb, body) => api("/api/v1/access-requests/" + encodeURIComponent(q.id) + "/" + verb, body);

// The admin token names no person, so deciding needs a sign-in; revoking does not.
const signin = () => state.signin || {on: false, email: ""};
function signInLink(text) {
  const a = el("a", "", text);
  a.href = "/admin/signin";
  a.target = "_blank"; // this page keeps its place and notices the sign-in on its next refresh
  a.rel = "noopener";
  return a;
}

function accessActions(q) {
  if (q.status === "active") return [button("Revoke", "danger", () => send(q, "revoke", {}))];
  if (q.status !== "pending") return [];
  // Clearing only takes access away, so it needs no named person.
  if (!signin().email) return [signin().on ? signInLink("Sign in to decide") : el("span", "sub", "Sign-in is not set up"),
    button("Clear", "danger", () => send(q, "revoke", {}))];
  const out = [];
  if (waiting(q)) {
    const length = picker("access " + q.id, [q.minutes, ...[240, 60, 30, 15].filter(m => m < q.minutes)], "Allow for", m => m + " min");
    out.push(length, button("Approve", "primary", () => send(q, "decide", {approve: true, minutes: Number(length.value)})));
  }
  out.push(button("Deny", "danger", () => send(q, "decide", {approve: false})));
  return out;
}

const accessDetails = q => [
  ["Role", roleOf(q.instance_id)], ["Machine", machineOf(q.instance_id)], ["Status", accessPill(q)],
  ["Action", el("code", "", q.action)], ["Resource", el("code", "", q.resource)], ["Minutes", String(q.minutes)],
  ["Purpose (written by the agent)", q.purpose], ["Requested by", q.requester || "unknown"], ["Asked", time(q.requested_at)],
  ["Decided by", q.decided_by], ["Until", q.status === "active" ? time(q.until) : ""], ["Agent", el("code", "", q.instance_id)],
];

const kill = a => a.status !== "active" ? [] : [button("Kill", "danger", () =>
  confirm("Revoke this " + a.agent_type + " agent and everything it started?")
    ? api("/api/v1/instances/revoke", {instance_id: a.instance_id, reason: "Killed from the agents dashboard"}) : null)];

const who = r => r.workstations ? r.workstations.map(hostName).join(", ") : "any workstation";
const lasting = r => !r.until ? pill("no expiry") : !live(r) ? pill("expired", "no") : ending(r) ? pill("expiring", "warn") : pill("current", "ok");

const roleActions = r => [
  button("Renew", "", () => confirm("Renew role " + r.name + " for " + months() + " month(s)?")
    ? api("/api/v1/admin/agent-roles", {name: r.name, workstations: r.workstations || [], parent_role: r.parent_role || "", months: months()}) : null),
  button("Delete", "danger", () => confirm("Delete role " + r.name + " and its approvals? Running " + r.name + " agents lose access.")
    ? api("/api/v1/admin/agent-roles", {name: r.name, delete: true}) : null),
];

const setRules = (enforce, rules) =>
  api("/api/v1/admin/policy/settings", {grant_rules: {enforce, rules: rules.map(plain)}});

function ruleActions(r) {
  const length = picker("rule " + keyOf(r), [1, 3, 6, 9, 12], "Renew for", m => m + (m === 1 ? " month" : " months"));
  return [length, button("Renew", "", () => setRules(state.enforce, state.rules.concat([{...r, months: Number(length.value)}]))),
    button("Remove", "danger", () => setRules(state.enforce, state.rules.filter(x => keyOf(x) !== keyOf(r))))];
}

const unticked = new Set();
function approveSuggested() {
  const list = state.suggested.filter(r => !unticked.has(keyOf(r)));
  if (!list.length || !confirm("Add " + list.length + " rule(s) and refuse anything no rule allows?")) return null;
  const length = Number(chosen.get("suggested") || 1);
  return setRules(true, state.rules.concat(list.map(r => ({...r, months: length}))));
}

/* ---- needs attention: most urgent first ---- */
function attention() {
  const out = [];
  const add = (rank, kind, cls, name, role, machine, since, src, actions, details, note = () => [], text = "") =>
    out.push({rank, kind, cls, name, role, machine, since, src, actions, details, note, text, id: kind + " " + (src.id || src.name || keyOf(src))});
  for (const q of state.access) if (waiting(q))
    add(1, "Agent is waiting", "no", q.action + " " + q.resource, roleOf(q.instance_id), machineOf(q.instance_id), q.requested_at, q, accessActions, accessDetails, () => accessNote(q), q.purpose);
  // An older version of a file that was since approved again needs nothing.
  const replaced = new Set(state.requests.filter(q => q.status === "approved" && q.replaces).map(q => q.replaces));
  for (const q of state.requests) if (!replaced.has(q.id)) {
    const s = programState(q), machine = q.host ? hostName(q.host) : "";
    if (s === "pending") add(q.replaces ? 0 : 2, q.replaces ? "Changed program" : "New program", q.replaces ? "no" : "warn",
      basename(q.program), q.name, machine, q.requested_at, q, programActions, programDetails, () => programNote(q), programText(q));
    else if (s === "expired" || s === "expiring") add(s === "expired" ? 3 : 4, "Program " + s, s === "expired" ? "no" : "warn",
      basename(q.program), q.name, machine, q.until, q, programActions, programDetails, () => [q.program], programText(q));
  }
  for (const r of state.roles) if (!live(r) || ending(r))
    add(live(r) ? 4 : 3, live(r) ? "Role expiring" : "Role expired", live(r) ? "warn" : "no", r.name, r.name, "", r.until, r, roleActions, roleDetails);
  for (const r of state.rules) if (r.until && (!live(r) || ending(r)))
    add(live(r) ? 4 : 3, live(r) ? "Rule expiring" : "Rule expired", live(r) ? "warn" : "no", r.action + " " + r.resource, r.agent_type, "", r.until, r, ruleActions, ruleDetails);
  return out.sort((a, b) => a.rank - b.rank || new Date(a.since) - new Date(b.since));
}

const roleDetails = r => [["Role", r.name], ["May be asked for by", who(r)], ["Only as a subagent of", r.parent_role],
  ["Until", day(r.until)], ["Status", lasting(r)]];
const ruleDetails = r => [["Role", r.agent_type], ["Action", el("code", "", r.action)], ["Resource", el("code", "", r.resource)],
  ["Until", day(r.until)], ["Status", lasting(r)]];

const passkeyState = k => k.revoked_at ? "revoked" : k.awaiting_admin ? "waiting" : "active";
const passkeyActions = k => {
  const send = (what, question) => async () => {
    if (confirm(question)) await api("/api/v1/admin/passkeys/" + what, {credential_id: k.credential_id});
  };
  if (passkeyState(k) === "revoked") return [];
  if (passkeyState(k) === "active") return [button("Revoke", "danger", send("revoke", "Revoke passkey " + k.fingerprint + " of " + k.user + "?"))];
  return [button("Confirm", "primary", send("confirm", "Only confirm if " + k.user + " sees the code " + k.fingerprint + " on their own screen. Confirm it?")),
    button("Reject", "danger", send("revoke", "Reject passkey " + k.fingerprint + " of " + k.user + "?"))];
};

/* ---- the views: each is columns over rows; a tab may replace any part of its view ---- */
const col = (head, sort, cell) => ({head, sort, cell: cell || sort});
const only = test => rows => () => rows().filter(test);
const requests = () => state.requests, access = () => state.access, agents = () => state.agents, calls = () => state.calls;
const passkeys = () => state.passkeys;

const VIEWS = {
  attention: {
    title: "Needs attention", hint: "Changed files first, then agents waiting, new programs, and what has expired or is about to.",
    months: true, key: r => r.id, empty: "Nothing needs attention.",
    cols: [col("What", r => r.rank, r => pill(r.kind, r.cls)), col("Item", r => r.name), col("Role", r => r.role || ""),
      col("Machine", r => r.machine), col("Since / until", r => r.since || "", r => time(r.since))],
    text: r => [r.kind, r.name, r.role, r.machine, r.text].join(" "), name: r => r.name, note: r => r.note(),
    actions: r => r.actions(r.src), details: r => r.details(r.src),
    tabs: [{id: "all", label: "All", rows: attention},
      {id: "programs", label: "Programs", rows: () => attention().filter(r => r.kind.includes("rogram"))},
      {id: "access", label: "Waiting agents", rows: () => attention().filter(r => r.kind === "Agent is waiting")},
      {id: "expiry", label: "Expiry", rows: () => attention().filter(r => r.rank >= 3)}],
  },
  programs: {
    title: "Programs", hint: "One approval covers a file on every laptop.", months: true,
    key: q => q.id, empty: "No programs here.", text: programText, name: q => basename(q.program), note: programNote,
    cols: [col("File", q => basename(q.program)), col("Role", q => q.name || ""), col("Status", programState, programPill),
      col("First asked from", q => hostName(q.host)), col("Running on", q => q.laptops || 0, q => q.laptops ? String(q.laptops) : ""),
      col("Approved until", q => q.status === "approved" ? q.until : "", q => q.status === "approved" ? day(q.until) : "")],
    sort: {col: 1, dir: 1}, actions: programActions, details: programDetails,
    select: {has: q => ui("programs").picked.has(q.id), set: (q, on) => on ? ui("programs").picked.add(q.id) : ui("programs").picked.delete(q.id)},
    bulk: rows => {
      const list = () => rows().filter(q => ui("programs").picked.has(q.id)), n = list().length;
      const both = [button("Approve selected", "primary", () => bulkPrograms("approve", list())), button("Block selected", "danger", () => bulkPrograms("block", list()))];
      for (const b of both) b.disabled = !n;
      return [el("span", "sub", n + " selected "), ...both];
    },
    tabs: [{id: "pending", label: "Needs decision", rows: only(q => q.status === "pending")(requests)},
      {id: "approved", label: "Approved", rows: only(q => q.status === "approved" && live(q))(requests)},
      {id: "expiring", label: "Expiring or expired", rows: only(q => q.status === "approved" && ending(q))(requests)},
      {id: "blocked", label: "Blocked", rows: only(q => q.status === "blocked")(requests)},
      {id: "all", label: "All", rows: requests, select: undefined, bulk: undefined}], // mixed states: approving here would unblock
  },
  agents: {
    title: "Agents", hint: "What is running now, and what ran before.", key: a => a.instance_id, empty: "No agents here.",
    cols: [col("Role", a => a.agent_type), col("Machine", a => hostName(a.host)),
      col("Status", a => a.status, a => pill(a.status, {active: "ok", revoked: "no"}[a.status])),
      col("Started", a => a.created_at, a => time(a.created_at)),
      col("Instance", a => a.instance_id, a => el("code", "", a.instance_id.split("/").pop()))],
    sort: {col: 3, dir: -1}, name: a => a.agent_type, actions: kill,
    text: a => [a.agent_type, hostName(a.host), a.status, a.instance_id].join(" "),
    details: a => [["Role", a.agent_type], ["Machine", hostName(a.host)], ["Status", a.status], ["Started", time(a.created_at)],
      ["Parent", a.parent ? el("code", "", a.parent) : ""], ["Instance", el("code", "", a.instance_id)]],
    tabs: [{id: "active", label: "Active", rows: only(a => a.status === "active")(agents)},
      {id: "ended", label: "Ended", rows: only(a => a.status === "ended")(agents)},
      {id: "revoked", label: "Revoked", rows: only(a => a.status === "revoked")(agents)},
      {id: "all", label: "All", rows: agents}],
  },
  access: {
    title: "Access requests", key: q => q.id, empty: "No agent has asked for access.",
    hint: () => {
      const rule = "One action on one resource, for one running agent. ";
      if (signin().email) return [rule + "Deciding as " + signin().email + "."];
      if (signin().on) return [rule + "Approving or denying needs a ", signInLink("sign-in with your identity provider"), ": the admin token names no person."];
      return [rule + "Approving or denying needs sign-in with an identity provider, which is not set up on this server (BAP_ADMIN_EMAILS with a provider's client ID and secret)."];
    },
    cols: [col("Role", q => roleOf(q.instance_id)), col("Machine", q => machineOf(q.instance_id)), col("Action", q => q.action),
      col("Resource", q => q.resource), col("Minutes", q => q.minutes, q => String(q.minutes)), col("Status", accessState, accessPill),
      col("Asked", q => q.requested_at, q => time(q.requested_at))],
    sort: {col: 6, dir: -1}, name: q => roleOf(q.instance_id), note: accessNote, actions: accessActions, details: accessDetails,
    text: q => [roleOf(q.instance_id), machineOf(q.instance_id), q.action, q.resource, q.purpose, q.requester, accessState(q)].join(" "),
    tabs: [{id: "waiting", label: "Needs decision", rows: only(waiting)(access)},
      {id: "active", label: "Active", rows: only(q => q.status === "active")(access)},
      {id: "all", label: "All", rows: access}],
  },
  roles: {
    title: "Roles", hint: "Only approved programs get an identity, under a role.", months: true, key: r => r.name, empty: "No roles yet. Approving a request can create one.",
    cols: [col("Role", r => r.name), col("May be asked for by", who), col("Only as a subagent of", r => r.parent_role || ""),
      col("Until", r => r.until, r => day(r.until)), col("Status", r => r.until, lasting)],
    name: r => r.name, actions: roleActions, details: roleDetails, text: r => [r.name, who(r), r.parent_role].join(" "),
    tabs: [{id: "all", label: "All", rows: () => state.roles},
      {id: "expiring", label: "Expiring or expired", rows: () => state.roles.filter(r => !live(r) || ending(r))}],
  },
  rules: {
    title: "Rules", hint: "What a role may do.", key: keyOf, empty: "No rules yet.", name: r => r.agent_type,
    cols: [col("Role", r => r.agent_type), col("Action", r => r.action, r => el("code", "", r.action)),
      col("Resource", r => r.resource, r => el("code", "", r.resource)), col("Until", r => r.until || "", r => day(r.until)), col("Status", r => r.until || "", lasting)],
    actions: ruleActions, details: ruleDetails, text: r => [r.agent_type, r.action, r.resource].join(" "),
    tabs: [{id: "all", label: "All", rows: () => state.rules},
      {id: "expiring", label: "Expiring or expired", rows: () => state.rules.filter(r => r.until && (!live(r) || ending(r)))},
      {id: "suggested", label: "Suggested", rows: () => state.suggested, actions: () => [],
        empty: "Nothing to suggest. Rules are suggested from what agents do in watch mode.",
        cols: [col("Role", r => r.agent_type), col("Action", r => r.action, r => el("code", "", r.action)),
          col("Resource", r => r.resource, r => el("code", "", r.resource)), col("Seen", r => r.seen, r => r.seen + "x")],
        select: {has: r => !unticked.has(keyOf(r)), set: (r, on) => on ? unticked.delete(keyOf(r)) : unticked.add(keyOf(r))},
        bulk: () => {
          const length = picker("suggested", [1, 3, 6, 9, 12], "Approve for", m => m + (m === 1 ? " month" : " months"));
          const go = button("Approve selected and start blocking", "primary", approveSuggested);
          go.disabled = !state.suggested.length;
          return [length, " ", go];
        }}],
  },
  calls: {
    title: "Calls", hint: "The last 500 decisions, newest first.", key: c => c.time + c.instance_id + c.action + c.resource, empty: "No calls yet.",
    cols: [col("Time", c => c.time, c => time(c.time)), col("Result", c => c.allowed ? 1 : 0, c => pill(c.allowed ? "allowed" : "refused", c.allowed ? "ok" : "no")),
      col("Role", c => c.agent_type), col("Machine", c => machineOf(c.instance_id)), col("Action", c => c.action, c => el("code", "", c.action)),
      col("Resource", c => c.resource, c => el("code", "", c.resource)), col("Reason", c => c.reason || "")],
    sort: {col: 0, dir: -1}, name: c => c.action, actions: () => [],
    text: c => [c.agent_type, machineOf(c.instance_id), c.action, c.resource, c.reason, c.allowed ? "allowed" : "refused"].join(" "),
    details: c => [["Time", time(c.time)], ["Result", c.allowed ? "allowed" : "refused"], ["Role", c.agent_type], ["Machine", machineOf(c.instance_id)],
      ["Action", el("code", "", c.action)], ["Resource", el("code", "", c.resource)], ["Reason", c.reason], ["Agent", el("code", "", c.instance_id)]],
    tabs: [{id: "all", label: "All", rows: calls}, {id: "refused", label: "Refused", rows: only(c => !c.allowed)(calls)},
      {id: "allowed", label: "Allowed", rows: only(c => c.allowed)(calls)}],
  },
  passkeys: {
    title: "Passkeys", hint: "Who can approve with a passkey. One added from a laptop waits here until you confirm its code with its owner.",
    key: k => k.credential_id, empty: "No passkeys. A person adds one with `bapedge passkey enroll`.", name: k => k.user,
    cols: [col("Person", k => k.user), col("Code", k => k.fingerprint, k => el("code", "", k.fingerprint)),
      col("Status", passkeyState, k => pill(passkeyState(k), {active: "ok", waiting: "warn", revoked: "no"}[passkeyState(k)])),
      col("Added", k => k.created_at, k => time(k.created_at))],
    sort: {col: 3, dir: -1}, actions: passkeyActions,
    text: k => [k.user, k.fingerprint, passkeyState(k)].join(" "),
    details: k => [["Person", k.user], ["Code", k.fingerprint], ["Status", passkeyState(k)], ["Added", time(k.created_at)],
      ["Added from", k.workstation ? hostName(k.workstation) : "a sign-in"], ["Confirmed by", k.confirmed_by || ""], ["Revoked by", k.revoked_by || ""]],
    tabs: [{id: "waiting", label: "Needs decision", rows: only(k => passkeyState(k) === "waiting")(passkeys)},
      {id: "active", label: "Active", rows: only(k => passkeyState(k) === "active")(passkeys)},
      {id: "all", label: "All", rows: passkeys}],
  },
  enroll: {title: "Enroll a laptop", hint: "A one-time code for someone who cannot use company sign-in."},
  settings: {title: "Settings", hint: "Who may enroll and ask."},
};

/* ---- the one list every view is drawn with ---- */
const PAGE = 50;
const uis = {};
const ui = name => uis[name] || (uis[name] = {tab: "", words: "", sort: VIEWS[name].sort || null, page: 0, picked: new Set(), open: null});
const current = () => {
  const name = host ? host.page() : location.hash.slice(1);
  return VIEWS[name] ? name : "attention";
};
let shown = [];

function counts() {
  return {attention: attention().length, programs: state.requests.filter(q => q.status === "pending").length,
    agents: state.agents.filter(a => a.status === "active").length, access: state.access.filter(waiting).length,
    passkeys: state.passkeys.filter(k => passkeyState(k) === "waiting").length};
}

// The same menu, in the same order, as the dashboard's: its pages are links, this page's are buttons.
const PAGES = (hash, label) => [label, "/dashboard/v3/" + hash];
const MENU = [
  ["Monitor", [PAGES("", "Agent activity"), PAGES("#events", "Events")]],
  ["Fleet", [PAGES("#workstations", "Registered agents"), PAGES("#discovery", "Discovery & coverage")]],
  ["Access", null],
  ["Administration", [PAGES("#admin", "Policies & approvals"), PAGES("#obo", "STS & OBO tokens")]],
];

function drawNav() {
  if (host) return;
  const n = state ? counts() : {}, name = current();
  const view = ([id, v]) => {
    const b = el("button", "", v.title);
    if (id === name) b.setAttribute("aria-current", "page");
    if (n[id] !== undefined) b.append(el("span", "count" + (id !== "agents" && n[id] ? " urgent" : ""), String(n[id])));
    b.onclick = () => { location.hash = id; };
    return b;
  };
  const link = ([label, href]) => {
    const a = el("a", "", label);
    a.href = href;
    return a;
  };
  $("nav").replaceChildren(...MENU.flatMap(([group, pages]) =>
    [el("span", "group", group), ...(pages ? pages.map(link) : Object.entries(VIEWS).map(view))]));
}

function draw(force) {
  const name = current(), view = VIEWS[name], u = ui(name);
  $("title").textContent = view.title;
  const hint = typeof view.hint === "function" ? view.hint() : [view.hint];
  for (const panel of document.querySelectorAll("[data-for]")) panel.hidden = panel.dataset.for !== name;
  $("listing").style.display = view.tabs ? "contents" : "none";
  if (!view.tabs) { $("hint").replaceChildren(...hint); drawn = ""; return; }

  const tab = view.tabs.find(t => t.id === u.tab) || view.tabs[0];
  const t = {...view, ...tab};
  const all = t.rows();
  // Only when what is listed changed: rebuilding would close an open dropdown under the admin.
  const signature = JSON.stringify([name, tab.id, all, state.roles, state.workstations, state.requests.length, state.signin, [...agentsByID.values()].map(a => a.status)]);
  if (!force && signature === drawn) return;
  // An open dropdown would close under a rebuild; the next refresh after it loses focus catches up.
  const focused = document.activeElement;
  if (!force && focused && focused.tagName === "SELECT" && focused.closest("#tbody, #drawer, #bulk")) return;
  drawn = signature;
  $("hint").replaceChildren(...hint,
    name === "agents" && state.agents_total > state.agents.length ? " Showing " + state.agents.length + " of " + state.agents_total + ": the oldest ended ones are left out." : "");

  $("tabs").replaceChildren(...view.tabs.map(x => {
    const b = el("button", "", x.label + " (" + x.rows().length + ")");
    b.setAttribute("role", "tab");
    b.setAttribute("aria-selected", String(x === tab));
    b.onclick = () => { u.tab = x.id; u.page = 0; u.picked.clear(); u.open = null; u.sort = x.cols ? null : view.sort || null; draw(true); };
    return b;
  }));
  $("monthsbox").hidden = !view.months;

  const words = u.words.toLowerCase().split(/\s+/).filter(Boolean);
  const found = all.filter(r => { const text = t.text(r).toLowerCase(); return words.every(w => text.includes(w)); });
  if (u.sort) {
    const by = t.cols[u.sort.col].sort;
    found.sort((a, b) => { const x = by(a), y = by(b); return u.sort.dir * (typeof x === "number" ? x - y : String(x).localeCompare(String(y))); });
  }
  u.page = Math.max(0, Math.min(u.page, Math.ceil(found.length / PAGE) - 1));
  shown = found.slice(u.page * PAGE, (u.page + 1) * PAGE);

  const head = el("tr");
  if (t.select) {
    const th = el("th"), box = el("input");
    box.type = "checkbox";
    box.setAttribute("aria-label", "Select this page");
    box.checked = shown.length > 0 && shown.every(t.select.has);
    box.onchange = () => { for (const r of shown) t.select.set(r, box.checked); draw(true); };
    th.append(box);
    head.append(th);
  }
  t.cols.forEach((c, i) => {
    const th = el("th"), sorted = u.sort && u.sort.col === i;
    const b = el("button", "", c.head + (sorted ? (u.sort.dir > 0 ? " ▲" : " ▼") : ""));
    b.onclick = () => { u.sort = {col: i, dir: sorted ? -u.sort.dir : 1}; u.page = 0; draw(true); };
    if (sorted) th.setAttribute("aria-sort", u.sort.dir > 0 ? "ascending" : "descending");
    th.append(b);
    head.append(th);
  });
  head.append(el("th"));
  $("thead").replaceChildren(head);

  $("tbody").replaceChildren(...shown.map(r => {
    const id = t.key(r), tr = el("tr", id === u.open ? "open" : t.select && t.select.has(r) && name === "programs" ? "picked" : "");
    const open = () => { u.open = u.open === id ? null : id; draw(true); };
    if (t.select) {
      const td = el("td"), box = el("input");
      box.type = "checkbox";
      box.setAttribute("aria-label", "Select " + t.name(r));
      box.checked = t.select.has(r);
      box.onchange = () => { t.select.set(r, box.checked); draw(true); };
      td.append(box);
      tr.append(td);
    }
    // The first text column opens the details, so the keyboard can reach them too.
    const link = t.cols[0].head === "What" ? 1 : 0;
    t.cols.forEach((c, i) => {
      const td = el("td"), value = c.cell(r);
      if (i === link) {
        const b = el("button", "link");
        b.append(value);
        b.onclick = open;
        td.append(b, ...(t.note ? t.note(r) : []).map(line => el("div", "sub", line)));
      } else td.append(value);
      tr.append(td);
    });
    const acts = el("td", "act");
    acts.append(...t.actions(r));
    tr.append(acts);
    tr.onclick = e => { if (!e.target.closest("button,input,select,a")) open(); };
    return tr;
  }));
  $("empty").textContent = found.length ? "" : words.length ? "Nothing matches." : t.empty;
  $("empty").hidden = found.length > 0;
  $("bulk").replaceChildren(...(t.bulk ? t.bulk(t.rows) : []));
  $("pageinfo").textContent = found.length ? (u.page * PAGE + 1) + "–" + (u.page * PAGE + shown.length) + " of " + found.length : "";
  $("prev").disabled = u.page === 0;
  $("next").disabled = (u.page + 1) * PAGE >= found.length;

  const opened = all.find(r => t.key(r) === u.open);
  $("drawer").hidden = !opened;
  if (opened) {
    const close = el("button", "", "Close");
    close.onclick = () => { u.open = null; draw(true); };
    const list = el("dl");
    for (const [label, value] of t.details(opened)) if (value) {
      const dd = el("dd");
      dd.append(value);
      list.append(el("dt", "", label), dd);
    }
    const acts = el("div", "acts");
    // A row's dropdown and its twin here share what was picked.
    acts.append(...t.actions(opened), close);
    $("drawer").replaceChildren(el("h2", "", t.name(opened)), list, acts);
  }
}

// Refills a dropdown without losing what the admin had picked.
function options(id, items) {
  const box = $(id), chosen = box.value;
  if (JSON.stringify(items) === box.dataset.items) return;
  box.dataset.items = JSON.stringify(items);
  box.replaceChildren(...items.map(([value, text]) => {
    const o = el("option", "", text);
    o.value = value;
    return o;
  }));
  if (items.some(([value]) => value === chosen)) box.value = chosen;
}

const ranges = text => text.split(/[\s,]+/).filter(Boolean);
const trust = () => state.host_trust || {enforce: false, networks: [], proxies: []};
let typing = false; // unsaved network edits are not overwritten by a refresh

function render() {
  hosts = new Map(state.workstations.map(w => [w.id, w.name]));
  agentsByID = new Map(state.agents.map(a => [a.instance_id, a]));
  $("mode").textContent = state.enforce ? "Blocking anything no rule allows" : "Watch mode: nothing is blocked";
  $("mode").className = "badge " + (state.enforce ? "enforce" : "watch");
  $("toggle").textContent = state.enforce ? "Switch to watch mode" : "Start blocking";
  if (!host) $("who").replaceChildren(signin().email ? document.createTextNode("Signed in as " + signin().email)
    : signin().on ? signInLink("Sign in with your identity provider") : "");
  if (!typing) {
    $("neton").checked = trust().enforce;
    $("nets").value = (trust().networks || []).join(", ");
    $("proxies").value = (trust().proxies || []).join(", ");
  }
  options("rolehost", [["", "Any workstation may ask"], ...state.workstations.map(w => [w.id, "Only " + hostName(w.id)])]);
  options("roleparent", [["", "No parent needed"], ...state.roles.map(r => [r.name, "Only as a subagent of " + r.name])]);
  options("rulerole", state.roles.map(r => [r.name, r.name]));
  drawNav();
  draw(false);
}

drawNav(); // the way to the other pages must not wait for data, or for sign-in
window.addEventListener("hashchange", () => {
  if (host || !state) return;
  const u = ui(current());
  u.open = null;
  $("search").value = u.words;
  $("tablebox").scrollTop = 0;
  drawNav();
  draw(true);
});
$("search").oninput = () => { const u = ui(current()); u.words = $("search").value; u.page = 0; draw(true); };
$("prev").onclick = () => { ui(current()).page--; $("tablebox").scrollTop = 0; draw(true); };
$("next").onclick = () => { ui(current()).page++; $("tablebox").scrollTop = 0; draw(true); };
$("errorclose").onclick = () => showError("");

const saveTrust = enforce => act(async () => {
  await api("/api/v1/admin/policy/settings", {grant_rules: {enforce: state.enforce, rules: state.rules.map(plain),
    host_trust: {enforce, networks: ranges($("nets").value), proxies: ranges($("proxies").value)}}});
  typing = false;
});
$("nets").oninput = $("proxies").oninput = () => { typing = true; };
$("neton").onchange = () => saveTrust($("neton").checked);
$("netform").onsubmit = e => { e.preventDefault(); saveTrust($("neton").checked); };

$("addrole").onsubmit = e => {
  e.preventDefault();
  act(async () => {
    const host = $("rolehost").value;
    await api("/api/v1/admin/agent-roles", {name: $("rolename").value.trim(), workstations: host ? [host] : [], parent_role: $("roleparent").value, months: Number($("rolemonths").value)});
    e.target.reset(); // a parent left selected would silently apply to the next role
  });
};

$("addprogram").onsubmit = e => {
  e.preventDefault();
  act(async () => {
    const name = $("programrole").value.trim();
    const create = !liveRole(name);
    if (create && !confirm("There is no current role " + name + ". Create it for " + months() + " month(s), open to any workstation?")) return;
    await api("/api/v1/admin/agent-approvals", {decision: "add", name, months: months(), create_role: create,
      program: $("programpath").value.trim(), fingerprint: $("programhash").value.trim(), env: ranges($("programenv").value)});
    e.target.reset();
  });
};

// The same scopes company sign-in gives a laptop when the identity provider names none.
$("enrollform").onsubmit = e => {
  e.preventDefault();
  act(async () => {
    const run = generation;
    const email = $("enrollemail").value.trim();
    $("enrollresult").replaceChildren(); // an earlier person's code must not pass for this one
    const out = await api("/api/v1/agents/pre-register", {app_id: "workstation-desktop", agent_name: "Workstation", owner_email: email,
      permitted_scopes: ["cli:exec", "mcp:access"], ttl_minutes: Number($("enrollminutes").value)});
    if (run !== generation) return; // the person who asked has left or signed out
    $("enrollresult").replaceChildren(
      el("p", "", "Ask " + email + " to run this on their laptop before " + time(out.expires_at) + ":"),
      el("code", "", "bapedge register --server " + location.origin + " --code " + out.one_time_code),
      el("p", "sub", "Change the server address if their laptop reaches the control plane another way."));
    e.target.reset();
  });
};

// A scan lists files; choosing some and approving them is the administrator's decision.
let scanned = [];
$("scanform").onsubmit = e => {
  e.preventDefault();
  act(() => {
    let found;
    try { found = JSON.parse($("scanjson").value); } catch (_) { found = null; }
    if (!Array.isArray(found)) throw new Error("That is not the output of `bapedge identity scan`.");
    $("scanlist").replaceChildren(...(scanned = found.map(f => {
      const row = el("label"), box = el("input");
      box.type = "checkbox";
      box.disabled = !f.fingerprint;
      const known = state.requests.find(q => q.fingerprint === f.fingerprint);
      row.append(box, el("span", "", f.program), el("span", "sub", f.kind === "launcher" ? "batch file: cannot be an agent" : f.kind + (known ? ", already " + known.status : "")));
      return {f, box, row};
    })).map(x => x.row));
    $("scanadd").hidden = !found.length;
  });
};
$("scanadd").onclick = () => act(async () => {
  const name = $("scanrole").value.trim(), picked = scanned.filter(x => x.box.checked);
  if (!name || !picked.length || !confirm("Approve " + picked.length + " file(s) as " + name + " for " + months() + " month(s)?")) return;
  let create = !liveRole(name);
  for (const x of picked) {
    await api("/api/v1/admin/agent-approvals", {decision: "add", name, months: months(), create_role: create,
      program: x.f.program, fingerprint: x.f.fingerprint});
    create = false;
    x.box.checked = false;
  }
});

$("addrule").onsubmit = e => {
  e.preventDefault();
  act(async () => {
    const rule = {agent_type: $("rulerole").value, action: $("ruleaction").value.trim(), resource: $("ruleresource").value.trim(), months: Number($("rulemonths").value)};
    await setRules(state.enforce, state.rules.concat([rule]));
    $("ruleresource").value = "";
  });
};

$("toggle").onclick = () => act(() => {
  const msg = state.enforce
    ? "Watch mode blocks nothing: agents will be allowed everything the gateway exposes. Continue?"
    : "From now on anything no rule allows is refused. You have " + state.rules.length + " rule(s). Continue?";
  return confirm(msg) ? setRules(!state.enforce, state.rules) : null;
});

function start() {
  $("login").hidden = true;
  $("app").hidden = false;
  showError("");
  last = "";
  refresh();
  clearInterval(timer);
  timer = setInterval(refresh, 1500);
}

/* ---- hosted in the v4 console ---- */
function hostShow() {
  const u = ui(current());
  u.open = null;
  $("search").value = u.words;
  generation++;
  hosted = true;
  showError("");
  if (state) draw(true);
  refresh();
  clearInterval(timer);
  timer = setInterval(refresh, 1500);
}

function hostHide() {
  generation++;
  hosted = false;
  clearInterval(timer);
}

// hostReset leaves nothing of the last person's view behind.
function hostReset() {
  hostHide();
  state = null;
  last = drawn = "";
  for (const name of Object.keys(uis)) delete uis[name];
  chosen.clear();
  unticked.clear();
  scanned = [];
  typing = false;
  for (const id of ["thead", "tbody", "tabs", "bulk", "drawer", "scanlist", "enrollresult", "hint"]) $(id).replaceChildren();
  $("drawer").hidden = true;
  $("title").textContent = "";
  $("mode").textContent = "";
  $("search").value = $("nets").value = $("proxies").value = $("scanjson").value = "";
}

if (host) {
  window.BapRegistry = {show: hostShow, hide: hostHide, reset: hostReset};
} else {
  $("signout").onclick = () => signedOut();
  $("login").onsubmit = e => {
    e.preventDefault();
    token = $("token").value.trim();
    $("token").value = "";
    if (!token) return;
    sessionStorage.setItem("bap_admin_token", token);
    start();
  };
  // Without a token, try the identity provider sign-in before asking for one.
  token ? start() : api("/api/v1/admin/agents/overview").then(start, () => signedOut());
}
