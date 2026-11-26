"use strict";

const $ = (sel) => document.querySelector(sel);

// h("tag.class", {attrs}, ...children) — tiny DOM builder; strings become text nodes (no HTML injection).
function h(tag, attrs, ...children) {
  const [name, ...classes] = tag.split(".");
  const el = document.createElement(name);
  if (classes.length) el.className = classes.join(" ");
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className += " " + v;
    else if (v === true) el.setAttribute(k, "");
    else el.setAttribute(k, v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

const state = { data: null, devices: [], devicesError: "" };

class AuthError extends Error {}

async function api(method, path, body) {
  const opts = { method, headers: {} };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  let json = null;
  try { json = await res.json(); } catch { /* empty body */ }
  if (res.status === 401 && path !== "/api/login") {
    showLogin();
    throw new AuthError("login required");
  }
  if (!res.ok) throw new Error((json && json.error) || res.statusText);
  return json;
}

function toast(msg, bad = false) {
  const t = $("#toast");
  t.textContent = msg;
  t.className = "toast" + (bad ? " bad" : "");
  t.hidden = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => (t.hidden = true), 3200);
}

function fmtBytes(n) {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), u.length - 1);
  return (n / 1024 ** i).toFixed(i ? 1 : 0) + " " + u[i];
}

function fmtAgo(iso) {
  if (!iso || iso.startsWith("0001")) return "never";
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return Math.round(s) + "s ago";
  if (s < 3600) return Math.round(s / 60) + "m ago";
  if (s < 86400) return Math.round(s / 3600) + "h ago";
  return Math.round(s / 86400) + "d ago";
}

function fmtUptime(iso) {
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  const d = Math.floor(s / 86400), hh = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return d ? `${d}d ${hh}h` : hh ? `${hh}h ${m}m` : `${m}m`;
}

const protoLabel = { tcp: "TCP", udp: "UDP", both: "TCP+UDP" };

function deviceByIP(ip) { return state.devices.find((d) => d.ip === ip); }
function deviceLabel(d) { return d ? d.name || d.hostname || (d.self ? "this server" : "") : ""; }

// ---------- login ----------

function showLogin() {
  $("#app").hidden = true;
  $("#login").hidden = false;
  stopPolling();
  $("#login-password").focus();
}

$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = $("#login-error");
  const btn = e.submitter || e.target.querySelector("button");
  err.hidden = true;
  btn.disabled = true;
  try {
    await api("POST", "/api/login", { password: $("#login-password").value });
    $("#login-password").value = "";
    start();
  } catch (ex) {
    err.textContent = ex.message;
    err.hidden = false;
  } finally {
    btn.disabled = false;
  }
});

$("#logout").addEventListener("click", async () => {
  await api("POST", "/api/logout").catch(() => {});
  showLogin();
});

// ---------- data loading ----------

let pollTimer = null, devTimer = null;

function stopPolling() {
  clearInterval(pollTimer);
  clearInterval(devTimer);
  pollTimer = devTimer = null;
}

async function loadState() {
  try {
    state.data = await api("GET", "/api/state");
    renderAgent();
    renderRules();
  } catch (e) {
    if (!(e instanceof AuthError)) toast("Failed to load state: " + e.message, true);
  }
}

async function loadDevices(scan = false) {
  const btn = $("#scan");
  if (scan) { btn.disabled = true; btn.textContent = "Scanning…"; }
  try {
    const r = await api("GET", "/api/devices" + (scan ? "?scan=1" : ""));
    state.devices = r.devices || [];
    state.devicesError = r.error || "";
    renderDevices();
    renderRules();
    if (scan && !r.error) toast(`Scan complete: ${state.devices.filter((d) => d.online).length} devices online`);
  } catch (e) {
    if (!(e instanceof AuthError)) toast("Failed to load devices: " + e.message, true);
  } finally {
    if (scan) { btn.disabled = false; btn.textContent = "Scan network"; }
  }
}

async function start() {
  $("#login").hidden = true;
  $("#app").hidden = false;
  await Promise.all([loadState(), loadDevices()]);
  stopPolling();
  pollTimer = setInterval(loadState, 4000);
  devTimer = setInterval(() => loadDevices(false), 30000);
}

// ---------- rendering ----------

function renderAgent() {
  const a = state.data.agent;
  const st = a.status;
  const pill = $("#agent-pill");
  pill.className = "pill " + (a.online ? "ok" : "bad");
  pill.textContent = a.online ? "Home agent online" : "Home agent offline";

  const item = (label, value) => h("div", null, h("span", null, label), h("strong", null, value));
  const info = $("#agent-info");
  info.replaceChildren(
    item("Home server", st ? `${st.hostname} (v${st.version})` : "—"),
    item("Agent uptime", st ? fmtUptime(st.started) : "—"),
    item("LAN subnets", st && st.subnets ? st.subnets.join(", ") : "—"),
    item("Last sync", fmtAgo(a.last_sync)),
    item("Last LAN scan", st ? fmtAgo(st.last_scan) : "—"),
    item("Public address", state.data.public_host || "VPS public IP"),
  );
  const err = $("#agent-error");
  err.hidden = !a.error;
  err.textContent = a.error ? "Cannot reach home agent: " + a.error : "";
}

function ruleStatus(r) {
  if (!r.enabled) return h("span.status-off", null, "Disabled");
  if (r.vps && r.vps.error) return h("span.status-bad", { title: r.vps.error }, "VPS: " + r.vps.error);
  if (!state.data.agent.online) return h("span.status-bad", null, "Home agent offline");
  if (r.home && r.home.error) return h("span.status-bad", { title: r.home.error }, "Home: " + r.home.error);
  if (!r.home) return h("span.status-off", null, "Syncing…");
  const active = r.vps ? r.vps.stats.active : 0;
  return h("span.status-ok", null, "Active", h("span.sub", null, `${active} open · ${r.vps ? r.vps.stats.total : 0} total`));
}

function renderRules() {
  if (!state.data) return;
  const rules = state.data.rules;
  const host = state.data.public_host;
  const tbody = $("#rules-table tbody");
  tbody.replaceChildren(...rules.map((r) => {
    const dev = deviceByIP(r.target_ip);
    const toggle = h("label.switch", { title: r.enabled ? "Disable" : "Enable" },
      h("input", { type: "checkbox", checked: r.enabled, onchange: (e) => toggleRule(r, e.target.checked) }),
      h("span"));
    const stats = r.vps ? r.vps.stats : null;
    return h("tr", { class: r.enabled ? "" : "disabled" },
      h("td", null, r.name, h("span.sub", null, protoLabel[r.proto])),
      h("td", null, h("span.mono", null, (host ? host : "") + ":" + r.public_port)),
      h("td.arrow", null, "→"),
      h("td", null, h("span.mono", null, `${r.target_ip}:${r.target_port}`),
        deviceLabel(dev) ? h("span.sub", null, deviceLabel(dev)) : null),
      h("td", null, ruleStatus(r)),
      h("td", null, stats ? h("span.small", null, `↓ ${fmtBytes(stats.bytes_in)}`, h("br"), `↑ ${fmtBytes(stats.bytes_out)}`) : "—"),
      h("td.right", null, h("span.actions-cell", null,
        toggle,
        h("button.small.ghost", { onclick: () => openRule(r) }, "Edit"),
        h("button.small.ghost.danger", { onclick: () => deleteRule(r) }, "Delete"))),
    );
  }));
  $("#rules-empty").hidden = rules.length > 0;
}

function renderDevices() {
  const filter = $("#device-filter").value.trim().toLowerCase();
  const showOffline = $("#show-offline").checked;
  const rules = state.data ? state.data.rules : [];
  const list = state.devices.filter((d) => {
    if (!showOffline && !d.online && !d.saved) return false;
    if (!filter) return true;
    return [d.name, d.hostname, d.ip, d.mac].some((v) => v && v.toLowerCase().includes(filter));
  });

  const err = $("#devices-error");
  err.hidden = !state.devicesError;
  err.textContent = state.devicesError ? "Showing cached list — " + state.devicesError : "";

  $("#devices-table tbody").replaceChildren(...list.map((d) => {
    const fw = rules.filter((r) => r.target_ip === d.ip);
    return h("tr", null,
      h("td", null, h("span.dot", { class: d.online ? "on" : "", title: d.online ? "online" : "offline" })),
      h("td", null, d.name || h("span.muted", null, "—"),
        d.self ? h("span.tag", null, "agent") : null,
        d.notes ? h("span.sub", null, d.notes) : null),
      h("td", null, h("span.mono", null, d.ip)),
      h("td", null, d.hostname || h("span.muted", null, "—")),
      h("td", null, h("span.mono.small", null, d.mac || "—")),
      h("td", null, fw.length ? fw.map((r) => h("span.tag", { title: r.name }, `:${r.public_port}→${r.target_port}`)) : h("span.muted", null, "—")),
      h("td.right", null, h("span.actions-cell", null,
        h("button.small.secondary", { onclick: () => openRule(null, d.ip) }, "Forward"),
        h("button.small.ghost", { onclick: () => openDevice(d) }, "Rename"))),
    );
  }));
  $("#devices-empty").hidden = list.length > 0;

  $("#device-options").replaceChildren(...state.devices.map((d) =>
    h("option", { value: d.ip }, deviceLabel(d) || d.mac || "")));
}

$("#device-filter").addEventListener("input", renderDevices);
$("#show-offline").addEventListener("change", renderDevices);
$("#scan").addEventListener("click", () => loadDevices(true));

// ---------- rule actions ----------

let editingRule = null;
const ruleDialog = $("#rule-dialog");
const ruleForm = $("#rule-form");

function openRule(rule, presetIP) {
  editingRule = rule;
  ruleForm.reset();
  $("#rule-title").textContent = rule ? "Edit forward" : "Add forward";
  $("#rule-error").hidden = true;
  $("#rule-test-result").textContent = "";
  const f = ruleForm.elements;
  if (rule) {
    f.name.value = rule.name;
    f.proto.value = rule.proto;
    f.public_port.value = rule.public_port;
    f.target_ip.value = rule.target_ip;
    f.target_port.value = rule.target_port;
    f.enabled.checked = rule.enabled;
  } else if (presetIP) {
    f.target_ip.value = presetIP;
    const d = deviceByIP(presetIP);
    if (d && (d.name || d.hostname)) f.name.value = d.name || d.hostname;
  }
  const reserved = state.data ? state.data.reserved.join(", ") : "";
  const tr = state.data ? state.data.tunnel_range : null;
  $("#rule-hint").textContent =
    `Reserved public ports: ${reserved}. Ports ${tr ? tr[0] + "-" + tr[1] : ""} are used internally for tunnels. ` +
    `Remember to open the public port in the VPS firewall.`;
  ruleDialog.showModal();
  (rule || presetIP ? f.public_port : f.name).focus();
}

// Mirror device port into public port when it's still empty (common case).
ruleForm.elements.target_port.addEventListener("change", (e) => {
  const pub = ruleForm.elements.public_port;
  if (!pub.value) pub.value = e.target.value;
});

$("#rule-cancel").addEventListener("click", () => ruleDialog.close());

ruleForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = ruleForm.elements;
  const body = {
    name: f.name.value,
    proto: f.proto.value,
    public_port: Number(f.public_port.value),
    target_ip: f.target_ip.value.trim(),
    target_port: Number(f.target_port.value),
    enabled: f.enabled.checked,
  };
  const err = $("#rule-error");
  err.hidden = true;
  try {
    if (editingRule) await api("PUT", "/api/rules/" + editingRule.id, body);
    else await api("POST", "/api/rules", body);
    ruleDialog.close();
    toast("Saved");
    await loadState();
    setTimeout(loadState, 1200); // pick up sync results
  } catch (ex) {
    if (ex instanceof AuthError) return;
    err.textContent = ex.message;
    err.hidden = false;
  }
});

$("#rule-test").addEventListener("click", async () => {
  const f = ruleForm.elements;
  const out = $("#rule-test-result");
  const ip = f.target_ip.value.trim(), port = Number(f.target_port.value);
  if (!ip || !port) { out.textContent = "Enter device IP and port first"; out.className = "small status-bad"; return; }
  out.textContent = "Testing…";
  out.className = "small muted";
  try {
    const r = await api("POST", "/api/probe", { ip, port });
    out.textContent = r.ok ? `TCP reachable (${r.latency_ms.toFixed(1)} ms)` : "Unreachable: " + r.error;
    out.className = "small " + (r.ok ? "status-ok" : "status-bad");
  } catch (ex) {
    out.textContent = ex.message;
    out.className = "small status-bad";
  }
});

async function toggleRule(rule, enabled) {
  try {
    await api("PUT", "/api/rules/" + rule.id, { ...rule, enabled });
    await loadState();
    setTimeout(loadState, 1200);
  } catch (ex) {
    if (!(ex instanceof AuthError)) toast(ex.message, true);
    loadState();
  }
}

async function deleteRule(rule) {
  if (!confirm(`Delete forward "${rule.name}" (public port ${rule.public_port})?`)) return;
  try {
    await api("DELETE", "/api/rules/" + rule.id);
    toast("Deleted");
    loadState();
  } catch (ex) {
    if (!(ex instanceof AuthError)) toast(ex.message, true);
  }
}

// ---------- device actions ----------

let editingDevice = null;
const devDialog = $("#device-dialog");
const devForm = $("#device-form");

function openDevice(d) {
  editingDevice = d;
  devForm.reset();
  $("#device-ip").textContent = [d.ip, d.hostname, d.mac].filter(Boolean).join(" · ");
  devForm.elements.name.value = d.name || "";
  devForm.elements.notes.value = d.notes || "";
  $("#device-forget").hidden = !d.saved;
  $("#device-error").hidden = true;
  devDialog.showModal();
  devForm.elements.name.focus();
}

$("#device-cancel").addEventListener("click", () => devDialog.close());

devForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("PUT", "/api/devices/" + encodeURIComponent(editingDevice.ip), {
      name: devForm.elements.name.value,
      notes: devForm.elements.notes.value,
    });
    devDialog.close();
    loadDevices();
  } catch (ex) {
    if (ex instanceof AuthError) return;
    $("#device-error").textContent = ex.message;
    $("#device-error").hidden = false;
  }
});

$("#device-forget").addEventListener("click", async () => {
  try {
    await api("DELETE", "/api/devices/" + encodeURIComponent(editingDevice.ip));
    devDialog.close();
    loadDevices();
  } catch (ex) {
    if (!(ex instanceof AuthError)) toast(ex.message, true);
  }
});

// ---------- boot ----------

(async () => {
  try {
    await api("GET", "/api/state");
    start();
  } catch {
    showLogin();
  }
})();
