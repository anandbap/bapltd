"use strict";
// Everything an agent can influence (types, actions, resources, reasons) is written with textContent.
const $ = id => document.getElementById(id);
let token = sessionStorage.getItem("bap_admin_token") || "";
let state = null, last = "", timer = null;
const unticked = new Set();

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
  const opts = {headers: {"X-BAP-Admin-Token": token}, cache: "no-store"};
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

function signedOut(message) {
  clearInterval(timer);
  token = "";
  sessionStorage.removeItem("bap_admin_token");
  $("app").hidden = true;
  $("login").hidden = false;
  $("error").textContent = message || "";
}

async function refresh() {
  try {
    const next = await api("/api/v1/admin/agents/overview");
    next.access = (await api("/api/v1/access-requests")).requests;
    state = next;
    const text = JSON.stringify(next);
    if (text !== last) { last = text; render(); }
  } catch (e) {
    if (e.status === 401 || e.status === 403) signedOut("That admin token was not accepted.");
    else $("error").textContent = "Cannot reach the control plane: " + e.message;
  }
}

function fill(id, items, emptyText, row) {
  const box = $(id);
  box.replaceChildren();
  if (!items.length) box.appendChild(el("div", "empty", emptyText));
  for (const item of items) box.appendChild(row(item));
}

function ruleText(r) {
  const d = el("div", "grow");
  d.append(el("strong", "", r.agent_type), document.createTextNode(" may "), el("code", "", r.action),
           document.createTextNode(" on "), el("code", "", r.resource));
  if (r.until) d.appendChild(el("div", "sub", live(r) ? "until " + new Date(r.until).toLocaleDateString() : "EXPIRED: renew it"));
  return d;
}

function render() {
  const enforcing = state.enforce;
  $("mode").textContent = enforcing ? "Blocking anything no rule allows" : "Watch mode: nothing is blocked";
  $("mode").className = "badge " + (enforcing ? "enforce" : "watch");
  $("toggle").textContent = enforcing ? "Switch to watch mode" : "Start blocking";

  fill("agents", state.agents, "No agents have started yet.", a => {
    const row = el("div", "row");
    const info = el("div", "grow");
    const meta = "started " + new Date(a.created_at).toLocaleTimeString() + (a.assurance ? "  ·  " + a.assurance : "");
    info.append(el("strong", "", a.agent_type), el("div", "sub", ""), el("div", "sub", meta));
    info.children[1].appendChild(el("code", "", a.instance_id));
    row.append(info, el("span", "pill " + (a.status === "active" ? "ok" : "no"), a.status));
    if (a.status === "active") {
      const kill = el("button", "danger", "Kill");
      kill.onclick = () => act(() => {
        if (!confirm("Revoke this " + a.agent_type + " agent and everything it started?")) return null;
        return api("/api/v1/instances/revoke", {instance_id: a.instance_id, reason: "Killed from the agents dashboard"});
      });
      row.appendChild(kill);
    }
    return row;
  });

  fill("calls", state.calls, "No calls yet.", c => {
    const row = el("div", "row");
    row.appendChild(el("span", "pill " + (c.allowed ? "ok" : "no"), c.allowed ? "ALLOWED" : "REFUSED"));
    const info = el("div", "grow");
    info.append(el("code", "", c.action + "  " + c.resource),
      el("div", "sub", new Date(c.time).toLocaleTimeString() + "  " + c.agent_type + (c.reason ? "  " + c.reason : "")));
    row.appendChild(info);
    return row;
  });

  fill("suggested", state.suggested, "Nothing to suggest. Rules are suggested from what agents do in watch mode.", r => {
    const row = el("label", "row");
    const box = el("input");
    box.type = "checkbox";
    box.checked = !unticked.has(keyOf(r));
    box.onchange = () => { box.checked ? unticked.delete(keyOf(r)) : unticked.add(keyOf(r)); };
    row.append(box, ruleText(r), el("span", "sub", "seen " + r.seen + "x"));
    return row;
  });
  $("approve").disabled = !state.suggested.length;

  renderRoles();

  fill("rules", state.rules, "No rules yet.", r => {
    const row = el("div", "row");
    const del = el("button", "", "Remove");
    del.onclick = () => act(() => setRules(state.enforce, state.rules.filter(x => keyOf(x) !== keyOf(r))));
    const months = el("select");
    months.setAttribute("aria-label", "Renew for");
    for (const m of [1, 3, 6, 9, 12]) months.add(new Option(m + (m === 1 ? " month" : " months"), m));
    row.append(ruleText(r), months, button("Renew", "", () => setRules(state.enforce, state.rules.concat([{...r, months: Number(months.value)}]))), del);
    return row;
  });
}

const setRules = (enforce, rules) =>
  api("/api/v1/admin/policy/settings", {grant_rules: {enforce, rules: rules.map(plain)}});

const hostName = id => {
  const w = state.workstations.find(x => x.id === id);
  return w && w.name ? w.name + " (" + id + ")" : id;
};

// Refills a dropdown without losing what the admin had picked.
function options(id, items) {
  const box = $(id), chosen = box.value;
  box.replaceChildren(...items.map(([value, text]) => {
    const o = el("option", "", text);
    o.value = value;
    return o;
  }));
  if (items.some(([value]) => value === chosen)) box.value = chosen;
}

function button(text, cls, fn) {
  const b = el("button", cls, text);
  b.onclick = () => act(fn);
  return b;
}

function renderRoles() {
  // Not while the admin is typing: a refresh would throw away what they have not saved.
  if (!document.activeElement || !["nets", "proxies"].includes(document.activeElement.id)) {
    $("neton").checked = trust().enforce;
    $("nets").value = (trust().networks || []).join(", ");
    $("proxies").value = (trust().proxies || []).join(", ");
  }
  options("rolehost", [["", "Any workstation may ask"], ...state.workstations.map(w => [w.id, "Only " + hostName(w.id)])]);
  options("roleparent", [["", "No parent needed"], ...state.roles.map(r => [r.name, "Only as a subagent of " + r.name])]);
  options("rulerole", state.roles.map(r => [r.name, r.name]));

  fill("access", state.access, "No agent has asked for access.", q => {
    const row = el("div", "row");
    const info = el("div", "grow");
    const agent = state.agents.find(a => a.instance_id === q.instance_id);
    const first = el("div");
    first.append(el("strong", "", agent ? agent.agent_type : q.instance_id), document.createTextNode(" asks to "), el("code", "", q.action),
      document.createTextNode(" on "), el("code", "", q.resource), document.createTextNode(" for " + q.minutes + " min"));
    info.append(first, el("div", "sub", "Purpose (written by the agent): " + q.purpose),
      el("div", "sub", "requested by " + (q.requester || "unknown") + (q.decided_by ? "  ·  decided by " + q.decided_by : "") +
        (q.status === "active" ? "  ·  until " + new Date(q.until).toLocaleTimeString() : "")));
    row.append(info, el("span", "pill " + (q.status === "active" ? "ok" : "no"), q.status));
    const send = (verb, body) => api("/api/v1/access-requests/" + encodeURIComponent(q.id) + "/" + verb, body);
    if (q.status === "pending") {
      const length = el("select");
      length.setAttribute("aria-label", "Allow for");
      for (const m of [q.minutes, ...[240, 60, 30, 15].filter(m => m < q.minutes)]) length.add(new Option(m + " min", m));
      row.append(length, button("Approve", "primary", () => send("decide", {approve: true, minutes: Number(length.value)})),
        button("Deny", "danger", () => send("decide", {approve: false})));
    } else if (q.status === "active") {
      row.appendChild(button("Revoke", "danger", () => send("revoke", {})));
    }
    return row;
  });

  fill("roles", state.roles, "No roles yet. Approving a request can create one.", r => {
    const row = el("div", "row");
    const info = el("div", "grow");
    const who = r.workstations ? r.workstations.map(hostName).join(", ") : "any workstation";
    info.append(el("strong", "", r.name),
      el("div", "sub", "may be asked for by " + who + (r.parent_role ? ", only as a subagent of " + r.parent_role : "")),
      el("div", "sub", live(r) ? "until " + new Date(r.until).toLocaleDateString() : "EXPIRED: create it again to renew it"));
    row.append(info, button("Delete", "danger", () =>
      confirm("Delete role " + r.name + " and its approvals? Running " + r.name + " agents lose access.")
        ? api("/api/v1/admin/agent-roles", {name: r.name, delete: true}) : null));
    return row;
  });

  const waiting = r => r.status === "pending" ? 0 : 1;
  fill("requests", [...state.requests].sort((a, b) => waiting(a) - waiting(b)), "No program has asked yet.", q => {
    const row = el("div", "row");
    const info = el("div", "grow");
    info.append(el("strong", "", q.name || "(no role named)"),
      el("div", "sub", q.program + "  on  " + hostName(q.host)),
      el("div", "sub", "code " + q.fingerprint.slice(0, 16) + (q.status === "approved" ? "  ·  until " + new Date(q.until).toLocaleDateString() : "")));
    row.append(info, el("span", "pill " + (q.status === "approved" ? "ok" : "no"), q.status));
    const decide = (decision, more) => api("/api/v1/admin/agent-approvals", {id: q.id, decision, ...more});
    if (q.status !== "approved" && q.name) {
      const months = el("select");
      months.setAttribute("aria-label", "Approve for");
      for (const m of [1, 3, 6, 9, 12]) months.add(new Option(m + (m === 1 ? " month" : " months"), m));
      row.append(months, button("Approve", "primary", () => {
        const create = !state.roles.some(r => r.name === q.name && live(r));
        if (create && !confirm("There is no current role " + q.name + ". Create it for " + months.value + " month(s), open to any workstation?")) return null;
        return decide("approve", {months: Number(months.value), create_role: create});
      }));
    }
    if (q.status !== "blocked") row.appendChild(button("Block", "danger", () => decide("block")));
    return row;
  });
}

const live = r => new Date(r.until) > new Date();

const ranges = text => text.split(/[\s,]+/).filter(Boolean);
const trust = () => state.host_trust || {enforce: false, networks: [], proxies: []};
const saveTrust = enforce => act(() => api("/api/v1/admin/policy/settings",
  {grant_rules: {enforce: state.enforce, rules: state.rules.map(plain),
    host_trust: {enforce, networks: ranges($("nets").value), proxies: ranges($("proxies").value)}}}));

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

$("addrule").onsubmit = e => {
  e.preventDefault();
  act(async () => {
    const rule = {agent_type: $("rulerole").value, action: $("ruleaction").value.trim(), resource: $("ruleresource").value.trim(), months: Number($("rulemonths").value)};
    await setRules(state.enforce, state.rules.concat([rule]));
    $("ruleresource").value = "";
  });
};

async function act(fn) {
  $("error").textContent = "";
  try { await fn(); } catch (e) { $("error").textContent = e.message; }
  last = "";
  refresh();
}

$("toggle").onclick = () => act(() => {
  const msg = state.enforce
    ? "Watch mode blocks nothing: agents will be allowed everything the gateway exposes. Continue?"
    : "From now on anything no rule allows is refused. You have " + state.rules.length + " rule(s). Continue?";
  return confirm(msg) ? setRules(!state.enforce, state.rules) : null;
});

$("approve").onclick = () => act(() => {
  const chosen = state.suggested.filter(r => !unticked.has(keyOf(r)));
  if (!confirm("Add " + chosen.length + " rule(s) and refuse anything no rule allows?")) return null;
  const months = Number($("suggestmonths").value);
  return setRules(true, state.rules.concat(chosen.map(r => ({...r, months}))));
});

function start() {
  $("login").hidden = true;
  $("app").hidden = false;
  $("error").textContent = "";
  last = "";
  refresh();
  clearInterval(timer);
  timer = setInterval(refresh, 1500);
}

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
