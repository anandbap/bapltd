"use strict";
// Everything an agent can influence (types, actions, resources, reasons) is written with textContent.
const $ = id => document.getElementById(id);
let token = sessionStorage.getItem("bap-admin-token") || "";
let state = null, last = "", timer = null;
const unticked = new Set();

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}
const keyOf = r => JSON.stringify([r.agent_type, r.action, r.resource]);
const plain = r => ({agent_type: r.agent_type, action: r.action, resource: r.resource});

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
  sessionStorage.removeItem("bap-admin-token");
  $("app").hidden = true;
  $("login").hidden = false;
  $("error").textContent = message || "";
}

async function refresh() {
  try {
    const next = await api("/api/v1/admin/agents/overview");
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

  fill("rules", state.rules, "No rules yet.", r => {
    const row = el("div", "row");
    const del = el("button", "", "Remove");
    del.onclick = () => act(() => setRules(state.enforce, state.rules.filter(x => keyOf(x) !== keyOf(r))));
    row.append(ruleText(r), del);
    return row;
  });
}

const setRules = (enforce, rules) =>
  api("/api/v1/admin/policy/settings", {grant_rules: {enforce, rules: rules.map(plain)}});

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
  return setRules(true, state.rules.concat(chosen));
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
  sessionStorage.setItem("bap-admin-token", token);
  start();
};
token ? start() : signedOut();
