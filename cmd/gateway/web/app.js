"use strict";

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

// h("tag.class", {attrs}, ...children): a tiny DOM builder. Strings become text nodes, so there is no HTML injection.
function h(tag, attrs, ...children) {
  const [name, ...classes] = tag.split(".");
  const el = document.createElement(name);
  if (classes.length) el.className = classes.join(" ");
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") { if (v) el.className = (el.className + " " + v).trim(); }
    else if (v === true) el.setAttribute(k, "");
    else el.setAttribute(k, v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

const SVGNS = "http://www.w3.org/2000/svg";
function icon(name, cls = "ic") {
  const s = document.createElementNS(SVGNS, "svg");
  s.setAttribute("class", cls);
  s.setAttribute("aria-hidden", "true");
  const u = document.createElementNS(SVGNS, "use");
  u.setAttribute("href", "#i-" + name);
  s.append(u);
  return s;
}

const state = {
  data: null,
  devices: [],
  devicesError: "",
  expanded: new Set(),   // device IPs whose port list is open
  scanning: new Set(),   // device IPs with a port scan in flight
  highlight: null,       // rule id to flash on the forwards tab
  dns: null,             // GET /api/dns
  dnsError: "",
  dnsEdit: null,         // {file, i}: the entry being edited
};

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
  if (!res.ok) throw Object.assign(new Error((json && json.error) || res.statusText), { status: res.status });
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

// ---------- formatting ----------

function fmtBytes(n) {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), u.length - 1);
  return (n / 1024 ** i).toFixed(i ? 1 : 0) + " " + u[i];
}

const isZeroTime = (iso) => !iso || iso.startsWith("0001");

function fmtAgo(iso) {
  if (isZeroTime(iso)) return "never";
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return Math.round(s) + "s ago";
  if (s < 3600) return Math.round(s / 60) + "m ago";
  if (s < 86400) return Math.round(s / 3600) + "h ago";
  return Math.round(s / 86400) + "d ago";
}

function fmtUptime(iso) {
  if (isZeroTime(iso)) return "—";
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  const d = Math.floor(s / 86400), hh = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return d ? `${d}d ${hh}h` : hh ? `${hh}h ${m}m` : `${m}m`;
}

const protoLabel = { tcp: "TCP", udp: "UDP", both: "TCP+UDP" };

const serviceNames = {
  21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 81: "HTTP", 88: "Kerberos",
  110: "POP3", 139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB", 548: "AFP", 554: "RTSP", 631: "IPP",
  853: "DNS over TLS", 873: "rsync", 1194: "OpenVPN", 1433: "MS SQL", 1883: "MQTT", 2049: "NFS",
  2375: "Docker", 2376: "Docker TLS", 3000: "Web app", 3001: "Web app", 3306: "MySQL", 3389: "RDP",
  4443: "HTTPS alt", 5000: "Web app", 5001: "Web app", 5055: "Overseerr", 5432: "PostgreSQL", 5900: "VNC",
  6379: "Redis", 6443: "Kubernetes", 7878: "Radarr", 8000: "HTTP alt", 8001: "HTTP alt", 8008: "HTTP alt",
  8080: "HTTP alt", 8081: "HTTP alt", 8082: "HTTP alt", 8083: "HTTP alt", 8085: "HTTP alt", 8086: "InfluxDB",
  8088: "HTTP alt", 8089: "HTTP alt", 8090: "HTTP alt", 8095: "HTTP alt", 8096: "Jellyfin", 8123: "Home Assistant",
  8200: "Vault", 8443: "HTTPS alt", 8444: "HTTPS alt", 8448: "Matrix", 8686: "Lidarr", 8787: "Readarr",
  8880: "HTTP alt", 8888: "HTTP alt", 8920: "Jellyfin HTTPS", 8989: "Sonarr", 9000: "Portainer",
  9001: "HTTP alt", 9090: "Prometheus", 9091: "Transmission", 9100: "Node exporter", 9443: "Portainer HTTPS",
  10000: "Webmin", 11434: "Ollama", 19999: "Netdata", 25565: "Minecraft", 27017: "MongoDB", 32400: "Plex",
  51413: "BitTorrent",
};

// Home agent display name; older agents only send the full hostname.
const agentName = (st) => (st ? st.name || st.hostname : "");

function deviceByIP(ip) { return state.devices.find((d) => d.ip === ip); }
function deviceLabel(d) { return d ? d.name || d.hostname || (d.self ? "home server" : "") : ""; }
const rules = () => (state.data ? state.data.rules : []);
// A rule without a public port is only reachable from the gateway server, at the agent's tunnel port.
const agentHost = () => new URL(state.data.gateway.agent).hostname;
const ruleAddr = (r) => r.public_port ? `${state.data.public_host || ""}:${r.public_port}` : `${agentHost()}:${r.tunnel_port}`;
const ruleStats = (r) => (r.gateway || r.home || {}).stats;

// LAN access: older gateways send no lan_access, older agents no status.lan_access.
const lan = () => (state.data && state.data.lan_access) || { enabled: [], error: "", status: null };
const lanEnabled = () => lan().enabled || [];

// lanProblems lists what keeps VPN access from working, so the tab shows readiness before anything is enabled.
function lanProblems() {
  const l = lan();
  if (!state.data.agent.online) return [];
  if (l.error) return [{ text: "the home agent did not take the device list", detail: l.error }];
  const st = l.status || {};
  const out = (st.problems || []).map((p) => ({ text: "home server not ready", detail: p }));
  if (st.error) out.push({ text: "some devices are not reachable", detail: st.error });
  return out;
}

// ---------- derived status ----------

function totals() {
  const t = { active: 0, total: 0, in: 0, out: 0, enabled: 0, listening: 0 };
  for (const r of rules()) {
    if (!r.enabled) continue;
    t.enabled++;
    if (r.gateway && !r.gateway.error) t.listening++;
    const s = ruleStats(r);
    if (s) { t.active += s.active; t.total += s.total; t.in += s.bytes_in; t.out += s.bytes_out; }
  }
  return t;
}

function issues() {
  const d = state.data;
  if (!d) return [];
  const out = [];
  if (!d.agent.online) {
    out.push({ level: "bad", text: "Home agent unreachable", detail: d.agent.error || "no response yet" });
  }
  for (const r of rules()) {
    if (!r.enabled) continue;
    if (r.gateway && r.gateway.error) out.push({ level: "bad", text: `“${r.name}”: public port ${r.public_port} is not listening on the gateway server`, detail: r.gateway.error, rule: r.id });
    if (d.agent.online && r.home && r.home.error) out.push({ level: "bad", text: `“${r.name}”: the home agent rejected this forward`, detail: r.home.error, rule: r.id });
    const dev = deviceByIP(r.target_ip);
    if (dev && !dev.online && d.agent.online) out.push({ level: "warn", text: `“${r.name}”: target ${r.target_ip} (${deviceLabel(dev) || "device"}) looks offline`, rule: r.id });
  }
  if (lanEnabled().length) for (const p of lanProblems()) out.push({ level: "warn", text: "VPN access: " + p.text, detail: p.detail, lan: true });
  if (state.devicesError) out.push({ level: "warn", text: "Device list is cached", detail: state.devicesError });
  return out;
}

function overall() {
  const d = state.data;
  if (!d) return { cls: "", text: "…" };
  if (!d.agent.online) return { cls: "bad", text: "Agent offline" };
  const list = issues();
  if (list.some((i) => i.level === "bad")) return { cls: "warn", text: "Degraded" };
  return { cls: "ok", text: "Operational" };
}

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

// ---------- navigation ----------

const VIEWS = ["status", "devices", "forwards", "lan-access", "dns", "about"];

function currentView() {
  const v = location.hash.slice(1);
  return VIEWS.includes(v) ? v : "status";
}

function showView() {
  const v = currentView();
  $$(".view").forEach((el) => (el.hidden = el.dataset.view !== v));
  $$(".sidebar a").forEach((a) => a.classList.toggle("active", a.dataset.tab === v));
  document.title = (v === "status" ? "" : $(`.sidebar a[data-tab="${v}"] span`).textContent + " · ") + "Kumodo";
}

function go(view) {
  if (location.hash !== "#" + view) location.hash = view;
  else showView();
  window.scrollTo(0, 0);
}

window.addEventListener("hashchange", () => {
  showView();
  renderAll();
  if (currentView() === "dns") loadDNS();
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
    state.updated = Date.now();
    renderAll();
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
    renderAll();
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
  showView();
  await Promise.all([loadState(), loadDevices(), currentView() === "dns" && loadDNS()]);
  stopPolling();
  pollTimer = setInterval(loadState, 4000);
  devTimer = setInterval(() => loadDevices(false), 30000);
}

// ---------- rendering ----------

function renderAll() {
  if (!state.data) return;
  renderChrome();
  const v = currentView();
  if (v === "status") renderStatus();
  if (v === "devices") renderDevices();
  if (v === "forwards") renderRules();
  if (v === "lan-access") renderLANAccess();
  if (v === "about") renderAbout();
  renderDeviceOptions();
}

function renderChrome() {
  const d = state.data;
  const o = overall();
  const pill = $("#overall-pill");
  pill.className = "pill " + o.cls;
  pill.textContent = o.text;

  const t = totals();
  const st = d.agent.status;
  const stat = (label, value, title) => h("span.top-stat", { title }, h("span", null, label), h("strong", null, value));
  $("#top-stats").replaceChildren(
    stat("Gateway up", fmtUptime(d.gateway && d.gateway.started), "Gateway server uptime"),
    stat("Agent up", d.agent.online && st ? fmtUptime(st.started) : "—", "Home agent uptime"),
    stat("Forwards", `${t.listening}/${rules().length}`, "Listening / total forwards"),
    stat("Connections", String(t.active), "Open connections right now"),
    stat("Traffic", `↓${fmtBytes(t.in)} ↑${fmtBytes(t.out)}`, "Since the gateway server started"),
  );

  $("#nav-status-dot").className = "nav-dot " + o.cls;
  const online = state.devices.filter((x) => x.online).length;
  $("#nav-devices-count").textContent = online || "";
  $("#nav-forwards-count").textContent = rules().length || "";
  $("#nav-lan-count").textContent = lanEnabled().length || "";
}

// --- status ---

function node(cls, iconName, title, sub, detail, badge) {
  return h("div.node", { class: cls },
    h("div.node-icon", null, icon(iconName)),
    h("strong", null, title),
    h("span.node-sub", null, sub),
    detail ? h("span.node-detail", null, detail) : null,
    badge ? h("span.node-badge", null, badge) : null);
}

function link(cls, label) {
  return h("div.link", { class: cls },
    h("span.link-line", null, cls === "bad" ? h("span.link-x", null, "✕") : null),
    h("span.link-label", null, label));
}

function renderStatus() {
  const d = state.data;
  const a = d.agent;
  const st = a.status;
  const t = totals();
  const list = issues();
  const gatewayBad = rules().some((r) => r.enabled && r.gateway && r.gateway.error);
  const homeBad = rules().some((r) => r.enabled && r.home && r.home.error);
  const devOnline = state.devices.filter((x) => x.online).length;
  const tunnel = a.online ? "ok" : "bad";

  $("#diagram").replaceChildren(
    node(a.online ? (homeBad ? "warn" : "ok") : "bad", "home", "Home agent",
      st ? agentName(st) : "unknown",
      a.online ? `${devOnline} LAN device${devOnline === 1 ? "" : "s"} online` : null,
      a.online ? (homeBad ? "Warning" : "Online") : "Offline"),
    link(tunnel, "WireGuard"),
    node(tunnel, "globe", "Internet", "encrypted tunnel", null, null),
    link(tunnel, a.online ? "synced " + fmtAgo(a.last_sync) : "no connection"),
    node(gatewayBad ? "warn" : "ok", "server", "Gateway server",
      d.public_host || (d.gateway && d.gateway.hostname) || "this server", null, gatewayBad ? "Warning" : "Online"),
    link(t.enabled === 0 ? "idle" : gatewayBad ? "warn" : "ok",
      t.enabled === 0 ? "no forwards" : `${t.listening} public port${t.listening === 1 ? "" : "s"}`),
    node(t.enabled === 0 ? "idle" : "ok", "globe", "Internet", "public clients",
      `${t.active} active connection${t.active === 1 ? "" : "s"}`, null),
  );

  const ul = $("#issues");
  if (!list.length) {
    ul.replaceChildren(h("li.issue.ok", null, h("span.dot.on"), h("div", null, h("strong", null, "All systems operational"),
      h("span.sub", null, `${t.listening} forward${t.listening === 1 ? "" : "s"} listening, home agent connected.`))));
  } else {
    ul.replaceChildren(...list.map((i) => h("li.issue", { class: i.level },
      h("span.dot", { class: i.level }),
      h("div", null, h("strong", null, i.text), i.detail ? h("span.sub.mono", null, i.detail) : null),
      i.rule ? h("a.small", { href: "#forwards", onclick: (e) => { e.preventDefault(); showRule(i.rule); } }, "View forward →") : null,
      i.lan ? h("a.small", { href: "#lan-access" }, "VPN access →") : null)));
  }

  const item = (label, value) => h("div.stat", null, h("span", null, label), h("strong", null, value));
  $("#stats-grid").replaceChildren(
    item("Gateway uptime", fmtUptime(d.gateway && d.gateway.started)),
    item("Agent uptime", a.online && st ? fmtUptime(st.started) : "—"),
    item("Home server", st ? `${agentName(st)} (v${st.version})` : "—"),
    item("Last sync", fmtAgo(a.last_sync)),
    item("Forwards listening", `${t.listening} of ${rules().length}`),
    item("Open connections", String(t.active)),
    item("Total connections", String(t.total)),
    item("Traffic in / out", `${fmtBytes(t.in)} / ${fmtBytes(t.out)}`),
    item("Devices online", `${devOnline} of ${state.devices.length}`),
    item("Last LAN scan", st ? fmtAgo(st.last_scan) : "—"),
    item("LAN subnets", st && st.subnets ? st.subnets.join(", ") : "—"),
    item("Public address", d.public_host || "unknown"),
  );
  $("#status-updated").textContent = "Updated " + new Date(state.updated).toLocaleTimeString();
}

// --- forwards ---

function ruleStatus(r) {
  if (!r.enabled) return h("span.status-off", null, "Disabled");
  if (r.gateway && r.gateway.error) return h("span.status-bad", { title: r.gateway.error }, "Gateway: " + r.gateway.error);
  if (!state.data.agent.online) return h("span.status-bad", null, "Home agent offline");
  if (r.home && r.home.error) return h("span.status-bad", { title: r.home.error }, "Home: " + r.home.error);
  if (!r.home) return h("span.status-off", null, "Syncing…");
  const s = ruleStats(r) || { active: 0, total: 0 };
  return h("span.status-ok", null, "Active", h("span.sub", null, `${s.active} open · ${s.total} total`));
}

function renderRules() {
  const list = rules();
  $("#rules-table tbody").replaceChildren(...list.map((r) => {
    const dev = deviceByIP(r.target_ip);
    const toggle = h("label.switch", { title: r.enabled ? "Disable" : "Enable" },
      h("input", { type: "checkbox", checked: r.enabled, onchange: (e) => toggleRule(r, e.target.checked) }),
      h("span"));
    const stats = ruleStats(r);
    return h("tr", { id: "rule-" + r.id, class: [r.enabled ? "" : "disabled", state.highlight === r.id ? "flash" : ""].join(" ").trim() },
      h("td", null, r.name, h("span.sub", null, protoLabel[r.proto])),
      h("td", null, h("span.mono.select-all", { title: "Click to select" }, ruleAddr(r)),
        r.public_port ? null : h("span.tag", { title: "No public port: only reachable from the gateway server, e.g. for a reverse proxy" }, "tunnel only")),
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
  $("#rules-empty").hidden = list.length > 0;
}

// Jump to the forwards tab and flash one rule.
function showRule(id) {
  state.highlight = id;
  go("forwards");
  renderAll();
  const row = document.getElementById("rule-" + id);
  if (row) row.scrollIntoView({ block: "center", behavior: "smooth" });
  clearTimeout(showRule._t);
  showRule._t = setTimeout(() => { state.highlight = null; if (currentView() === "forwards") renderRules(); }, 2200);
}

// Jump to the forwards tab with the add dialog prefilled.
function forwardPort(ip, port) {
  go("forwards");
  renderAll();
  openRule(null, ip, port);
}

// --- devices ---

function portsCell(d) {
  const n = (d.ports || []).length;
  if (state.scanning.has(d.ip)) return h("span.muted.small", null, "Scanning…");
  if (isZeroTime(d.ports_scanned)) return h("span.muted", null, "—");
  if (!n) return h("span.muted.small", null, "none found");
  const open = state.expanded.has(d.ip);
  return h("button.small.ports-toggle", {
    "aria-expanded": open ? "true" : "false",
    onclick: () => { open ? state.expanded.delete(d.ip) : state.expanded.add(d.ip); renderDevices(); },
  }, `${n} port${n === 1 ? "" : "s"}`, h("span.chev", null, open ? "▴" : "▾"));
}

function portsRow(d) {
  const fw = rules().filter((r) => r.target_ip === d.ip);
  const chips = (d.ports || []).map((p) => {
    const used = fw.filter((r) => r.target_port === p);
    return h("li.port", null,
      h("span.port-num.mono", null, p),
      h("span.port-name", null, serviceNames[p] || ""),
      used.length
        ? used.map((r) => h("a.port-link.linked", { href: "#forwards", onclick: (e) => { e.preventDefault(); showRule(r.id); } },
            `Forwarded on ${r.public_port ? ":" + r.public_port : "tunnel"} →`))
        : h("a.port-link", { href: "#forwards", onclick: (e) => { e.preventDefault(); forwardPort(d.ip, p); } }, "Forward this port →"));
  });
  const scanned = d.full_scan && !isZeroTime(d.full_scan)
    ? `Full scan ${fmtAgo(d.full_scan)} · last checked ${fmtAgo(d.ports_scanned)}`
    : `Common ports checked ${fmtAgo(d.ports_scanned)}`;
  return h("tr.ports-row", null, h("td", { colspan: "7" },
    h("ul.ports", null, chips),
    h("p.muted.small", null, scanned)));
}

function renderDevices() {
  const filter = $("#device-filter").value.trim().toLowerCase();
  const showOffline = $("#show-offline").checked;
  const allRules = rules();
  const list = state.devices.filter((d) => {
    if (!showOffline && !d.online && !d.saved) return false;
    if (!filter) return true;
    return [d.name, d.hostname, d.ip, d.mac].some((v) => v && v.toLowerCase().includes(filter));
  });

  const err = $("#devices-error");
  err.hidden = !state.devicesError;
  err.textContent = state.devicesError ? "Showing cached list: " + state.devicesError : "";

  const rows = [];
  for (const d of list) {
    const fwCount = allRules.filter((r) => r.target_ip === d.ip).length;
    rows.push(h("tr", { class: state.expanded.has(d.ip) ? "expanded" : "" },
      h("td", null, h("span.dot", { class: d.online ? "on" : "", title: d.online ? "online" : "offline" })),
      h("td", null, d.name || h("span.muted", null, "—"),
        d.self ? h("span.tag", null, "agent") : null,
        fwCount ? h("span.tag.accent", { title: "Port forwards to this device" }, `${fwCount} forward${fwCount === 1 ? "" : "s"}`) : null,
        d.notes ? h("span.sub", null, d.notes) : null),
      h("td", null, h("span.mono", null, d.ip)),
      h("td", null, d.hostname || h("span.muted", null, "—")),
      h("td", null, h("span.mono.small", null, d.mac || "—")),
      h("td", null, portsCell(d)),
      h("td.right", null, h("span.actions-cell", null,
        h("button.small.ghost", { onclick: () => scanPorts(d), disabled: state.scanning.has(d.ip) || !d.online, title: "Scan all 65 535 TCP ports" }, "Full scan"),
        h("button.small.ghost", { onclick: () => openDevice(d) }, "Rename"))),
    ));
    if (state.expanded.has(d.ip) && (d.ports || []).length) rows.push(portsRow(d));
  }
  $("#devices-table tbody").replaceChildren(...rows);
  $("#devices-empty").hidden = list.length > 0;
}

function renderDeviceOptions() {
  $("#device-options").replaceChildren(...state.devices.map((d) =>
    h("option", { value: d.ip }, deviceLabel(d) || d.mac || "")));
}

async function scanPorts(d) {
  state.scanning.add(d.ip);
  renderDevices();
  toast(`Scanning all ports on ${d.ip}, this can take up to a minute…`);
  try {
    const res = await api("POST", "/api/devices/" + encodeURIComponent(d.ip) + "/scan", { full: true });
    const n = (res.ports || []).length;
    toast(`${d.ip}: ${n} open port${n === 1 ? "" : "s"}`);
    if (n) state.expanded.add(d.ip);
    await loadDevices();
  } catch (ex) {
    if (!(ex instanceof AuthError)) toast("Port scan failed: " + ex.message, true);
  } finally {
    state.scanning.delete(d.ip);
    renderDevices();
  }
}

$("#device-filter").addEventListener("input", renderDevices);
$("#show-offline").addEventListener("change", renderDevices);
$("#scan").addEventListener("click", () => loadDevices(true));

// --- about ---

function renderAbout() {
  const d = state.data;
  const st = d.agent.status;
  $("#about-version").textContent = "v" + d.version;
  const kv = (k, v) => [h("dt", null, k), h("dd", null, v)];
  $("#about-config").replaceChildren(...[
    kv("Public address", d.public_host
      ? [h("span.mono.select-all", { title: "Click to select" }, d.public_host), h("span.tag", { title: "Looked up via ipinfo.io every 6 hours" }, "auto-detected")]
      : "unknown (lookup failed, see the wgf-gateway log)"),
    kv("Portal", h("span.mono", null, d.gateway ? d.gateway.listen : "—")),
    kv("Home agent API", h("span.mono", null, d.gateway ? d.gateway.agent : "—")),
    kv("Tunnel ports", h("span.mono", null, d.tunnel_range.join("–"))),
    kv("Reserved public ports", h("span.mono", null, d.reserved.join(", "))),
    kv("LAN subnets", st && st.subnets ? h("span.mono", null, st.subnets.join(", ")) : "—"),
    kv("Gateway host", d.gateway ? d.gateway.hostname : "—"),
    kv("Home name", st ? agentName(st) : "—"),
    kv("Home host", st ? `${st.hostname} (agent v${st.version})` : "—"),
  ].flat());
}

// --- VPN access ---

function lanStatusCell(d, enabled) {
  if (d.self) return h("span.status-off", null, "Always reachable", h("span.sub", null, "it is the home server"));
  if (!enabled) return h("span.status-off", null, "Off");
  if (!state.data.agent.online) return h("span.status-bad", null, "Home agent offline");
  const l = lan();
  if (l.error) return h("span.status-bad", { title: l.error }, "Not applied");
  if (((l.status || {}).ips || []).includes(d.ip)) return h("span.status-ok", null, "Reachable from VPN");
  if (l.status && l.status.error) return h("span.status-bad", { title: l.status.error }, "Not applied");
  return h("span.status-off", null, "Syncing…");
}

function renderLANAccess() {
  const enabled = lanEnabled();
  const problems = lanProblems();
  const ul = $("#lan-issues");
  ul.hidden = !problems.length;
  ul.replaceChildren(...problems.map((p) => h("li.issue.warn", null, h("span.dot.warn"),
    h("div", null, h("strong", null, p.text), h("span.sub.mono", null, p.detail)))));

  // Enabled IPs stay listed even when discovery no longer sees them, so they can be turned off.
  const list = state.devices.filter((d) => d.online || d.saved || enabled.includes(d.ip));
  for (const ip of enabled) if (!list.some((d) => d.ip === ip)) list.push({ ip });
  $("#lan-table tbody").replaceChildren(...list.map((d) => {
    const on = enabled.includes(d.ip);
    return h("tr", null,
      h("td", null, h("span.dot", { class: d.online ? "on" : "", title: d.online ? "online" : "offline" })),
      h("td", null, deviceLabel(d) || h("span.muted", null, "—"), d.self ? h("span.tag", null, "agent") : null),
      h("td", null, h("span.mono.select-all", { title: "Click to select" }, d.ip)),
      h("td", null, lanStatusCell(d, on)),
      h("td.right", null, d.self ? null : h("label.switch", { title: on ? "Block VPN access" : "Allow VPN access" },
        h("input", { type: "checkbox", checked: on, onchange: (e) => toggleLAN(d.ip, e.target.checked) }),
        h("span"))));
  }));
  $("#lan-empty").hidden = list.length > 0;

  const st = state.data.agent.status;
  const subnets = st && st.subnets && st.subnets.length ? st.subnets.join(", ") : "the LAN subnet";
  $$(".lan-subnets").forEach((el) => (el.textContent = subnets));
}

async function toggleLAN(ip, enabled) {
  try {
    await api("PUT", "/api/lan-access/" + encodeURIComponent(ip), { enabled });
    await loadState();
    setTimeout(loadState, 1200); // pick up the agent's result
  } catch (ex) {
    if (!(ex instanceof AuthError)) toast(ex.message, true);
    loadState();
  }
}

// --- Local DNS ---
// Rendered only when the DNS list loads or changes, never by the 4s poll, so typing isn't lost.

async function loadDNS() {
  try {
    state.dns = await api("GET", "/api/dns");
    state.dnsError = "";
  } catch (ex) {
    if (ex instanceof AuthError) return;
    state.dnsError = ex.message;
  }
  renderDNS();
}

function renderDNS() {
  const d = state.dns;
  const avail = !!(d && d.available);
  $("#dns-error").hidden = !state.dnsError;
  $("#dns-error").textContent = state.dnsError;
  $("#dns-unavailable").hidden = !d || avail;
  $("#dns-unavailable-text").textContent = d && !avail ? "Local DNS is not available: " + (d.error || "unknown reason") : "";
  $("#dns-new-form").hidden = !avail;
  if (d && d.dir) $("#dns-dir").textContent = d.dir;
  const files = avail ? d.files || [] : [];
  $("#dns-files").replaceChildren(...files.map(dnsCard));
  $("#dns-empty").hidden = !avail || files.length > 0;
}

function dnsCard(f) {
  const n = f.entries.length;
  const deletable = !f.read_only && !f.other_lines;
  const head = h("div.dns-head", null,
    h("h3.mono", null, f.name),
    h("span.tag", null, `${n} entr${n === 1 ? "y" : "ies"}`),
    f.other_lines ? h("span.tag", { title: "Comments and other dnsmasq settings. They are kept as they are; change them on the home server." },
      `${f.other_lines} other line${f.other_lines === 1 ? "" : "s"}`) : null,
    f.read_only ? h("span.tag.warn", { title: f.read_only }, "read-only") : null,
    h("div.spacer"),
    h("button.small.ghost.danger", {
      disabled: !deletable, onclick: () => deleteDNSFile(f),
      title: deletable ? "Delete this file" : "Only files without other lines can be deleted here",
    }, "Delete file"));
  if (f.read_only) return h("div.card.dns-file", null, head, h("p.muted.small.dns-note", null, "Can't be edited here: " + f.read_only));

  const edit = state.dnsEdit && state.dnsEdit.file === f.name ? state.dnsEdit.i : -1;
  const rows = f.entries.map((e, i) => {
    const label = deviceLabel(deviceByIP(e.ip));
    return h("tr", { class: i === edit ? "editing" : "" },
      h("td", null, h("span.mono.select-all", null, e.domain)),
      h("td", null, h("span.mono", null, e.ip), label ? h("span.sub", null, label) : null),
      h("td.right", null, h("span.actions-cell", null,
        h("button.small.ghost", { onclick: () => editDNSEntry(f, i) }, "Edit"),
        h("button.small.ghost.danger", { onclick: () => removeDNSEntry(f, i) }, "Delete"))));
  });
  const cur = edit >= 0 ? f.entries[edit] : null;
  const form = h("form.dns-add", { "data-file": f.name, onsubmit: (ev) => { ev.preventDefault(); saveDNSEntry(f, edit, ev.target.elements); } },
    h("input", { name: "domain", placeholder: "nas.home", required: true, autocomplete: "off", "aria-label": "Domain", value: cur && cur.domain }),
    h("span.muted", null, "→"),
    h("input", { name: "ip", placeholder: "192.168.1.x", required: true, autocomplete: "off", "aria-label": "IP address", list: "device-options", value: cur && cur.ip }),
    h("button.primary", { type: "submit" }, cur ? "Save" : "Add"),
    cur ? h("button.ghost", { type: "button", onclick: () => { state.dnsEdit = null; renderDNS(); } }, "Cancel") : null);
  return h("div.card.dns-file", null, head,
    n ? h("div.table-wrap", null, h("table", null,
      h("thead", null, h("tr", null, h("th", null, "Domain"), h("th", null, "IP"), h("th"))),
      h("tbody", null, rows))) : h("p.empty", null, "No entries yet."),
    form);
}

function focusDNSForm(file) {
  const form = $$(".dns-add").find((el) => el.dataset.file === file);
  if (form) form.elements.domain.focus();
}

function editDNSEntry(f, i) {
  state.dnsEdit = { file: f.name, i };
  renderDNS();
  focusDNSForm(f.name);
}

// putDNS sends the file's full entry list. A conflict means the file changed on the home server: reload it.
async function putDNS(f, entries, done) {
  try {
    await api("PUT", "/api/dns/" + encodeURIComponent(f.name), { hash: f.hash, entries });
  } catch (ex) {
    if (ex instanceof AuthError) return;
    toast(ex.message, true);
    if (ex.status === 409) loadDNS();
    return;
  }
  state.dnsEdit = null;
  toast(done);
  await loadDNS();
  focusDNSForm(f.name);
}

function saveDNSEntry(f, i, el) {
  const entry = { domain: el.domain.value.trim(), ip: el.ip.value.trim() };
  const entries = f.entries.slice();
  if (i >= 0) entries[i] = entry;
  else entries.push(entry);
  putDNS(f, entries, i >= 0 ? "Saved" : `Added ${entry.domain}`);
}

function removeDNSEntry(f, i) {
  const e = f.entries[i];
  if (!confirm(`Delete ${e.domain} → ${e.ip} from ${f.name}?`)) return;
  putDNS(f, f.entries.filter((_, j) => j !== i), "Deleted");
}

async function deleteDNSFile(f) {
  const n = f.entries.length;
  if (!confirm(`Delete ${f.name}${n ? ` and its ${n} entr${n === 1 ? "y" : "ies"}` : ""}?`)) return;
  try {
    await api("DELETE", "/api/dns/" + encodeURIComponent(f.name) + "?hash=" + encodeURIComponent(f.hash));
    toast("Deleted " + f.name);
  } catch (ex) {
    if (ex instanceof AuthError) return;
    toast(ex.message, true);
  }
  loadDNS();
}

$("#dns-new-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const input = e.target.elements.name;
  let name = input.value.trim().toLowerCase();
  if (!name.endsWith(".conf")) name += ".conf";
  try {
    await api("PUT", "/api/dns/" + encodeURIComponent(name), { hash: "", entries: [] });
  } catch (ex) {
    if (!(ex instanceof AuthError)) toast(ex.message, true);
    return;
  }
  input.value = "";
  toast("Created " + name);
  await loadDNS();
  focusDNSForm(name);
});

// ---------- rule actions ----------

let editingRule = null;
const ruleDialog = $("#rule-dialog");
const ruleForm = $("#rule-form");

function suggestPublicPort(port) {
  const d = state.data;
  if (!d || !port) return "";
  const [lo, hi] = d.tunnel_range;
  const taken = (p) => d.reserved.includes(p) || (p >= lo && p <= hi) || rules().some((r) => r.public_port === p);
  return taken(port) ? "" : port;
}

// Without a public port the gateway server opens nothing to the internet; the field is disabled
// so the browser skips its validation, and the submit sends 0.
function syncNoPublic() {
  const f = ruleForm.elements;
  f.public_port.disabled = f.no_public.checked;
}
ruleForm.elements.no_public.addEventListener("change", syncNoPublic);

function openRule(rule, presetIP, presetPort) {
  editingRule = rule;
  ruleForm.reset();
  $("#rule-title").textContent = rule ? "Edit forward" : "Add forward";
  $("#rule-error").hidden = true;
  $("#rule-test-result").textContent = "";
  const f = ruleForm.elements;
  if (rule) {
    f.name.value = rule.name;
    f.proto.value = rule.proto;
    f.public_port.value = rule.public_port || "";
    f.no_public.checked = !rule.public_port;
    f.target_ip.value = rule.target_ip;
    f.target_port.value = rule.target_port;
    f.enabled.checked = rule.enabled;
  } else if (presetIP) {
    f.target_ip.value = presetIP;
    const d = deviceByIP(presetIP);
    const base = d ? d.name || d.hostname : "";
    const svc = presetPort ? serviceNames[presetPort] : "";
    f.name.value = [base, svc].filter(Boolean).join(" ");
    if (presetPort) {
      f.target_port.value = presetPort;
      f.public_port.value = suggestPublicPort(presetPort);
    }
  }
  const d = state.data;
  $("#rule-hint").textContent = d
    ? `Reserved public ports: ${d.reserved.join(", ")}. Ports ${d.tunnel_range.join("-")} are used internally for tunnels. ` +
      `Remember to open the public port in the gateway server firewall.`
    : "";
  syncNoPublic();
  const tip = d
    ? "The gateway server opens no public port for this forward. The device stays reachable from the gateway server itself, " +
      `at ${agentHost()}:<tunnel port> (shown after saving). Handy for a reverse proxy like Caddy running there.`
    : "";
  $("#no-public-info").dataset.tip = tip;
  $("#no-public-info").setAttribute("aria-label", tip);
  ruleDialog.showModal();
  (rule || presetPort ? f.public_port : presetIP ? f.target_port : f.name).focus();
}

$("#add-rule").addEventListener("click", () => openRule(null));

// Copy the device port into the public port while the public port is still empty (the usual case).
ruleForm.elements.target_port.addEventListener("change", (e) => {
  const pub = ruleForm.elements.public_port;
  if (!pub.value) pub.value = suggestPublicPort(Number(e.target.value));
});

$("#rule-cancel").addEventListener("click", () => ruleDialog.close());

ruleForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = ruleForm.elements;
  const body = {
    name: f.name.value,
    proto: f.proto.value,
    public_port: f.no_public.checked ? 0 : Number(f.public_port.value),
    target_ip: f.target_ip.value.trim(),
    target_port: Number(f.target_port.value),
    enabled: f.enabled.checked,
  };
  const err = $("#rule-error");
  err.hidden = true;
  try {
    const saved = editingRule
      ? await api("PUT", "/api/rules/" + editingRule.id, body)
      : await api("POST", "/api/rules", body);
    ruleDialog.close();
    toast("Saved");
    await loadState();
    if (saved && saved.id) showRule(saved.id);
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
  if (!confirm(`Delete forward "${rule.name}" (${ruleAddr(rule)})?`)) return;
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
