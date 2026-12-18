const $ = (id) => document.getElementById(id);
let data = null;
let relays = [];
let busy = false;
let primed = false;
let tunnelWait = null;
let phase = "down";
let source = null;
let poll = 0;

const phases = {
  up: { live: "Protected", state: "Connected", via: "Through Mullvad", dot: "" },
  connecting: { live: "Connecting", state: "Connecting", via: "Connecting", dot: "dot w pulse" },
  reconnecting: { live: "Reconnecting", state: "Reconnecting", via: "Reconnecting", dot: "dot w pulse" },
  disconnecting: { live: "Disconnecting", state: "Disconnecting", via: "Disconnecting", dot: "dot r" },
  down: { live: "Paused", state: "Disconnected", via: "Paused", dot: "dot r" },
};

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}

async function api(path, body) {
  const res = await fetch(path, body == null ? undefined : {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  let payload = null;
  if (text) {
    try { payload = JSON.parse(text); } catch { payload = null; }
  }
  if (res.status === 401 && path !== "/api/login") {
    showLogin();
    throw new Error("Sign in.");
  }
  if (!res.ok) throw new Error((payload && payload.error) || "Request failed");
  return payload;
}

function showLogin() {
  $("boot").hidden = true;
  $("login").hidden = false;
  $("app").hidden = true;
  stopLive();
  primed = false;
  data = null;
  tunnelWait = null;
}

function showApp() {
  $("boot").hidden = true;
  $("login").hidden = true;
  $("app").hidden = false;
  showPage();
}

function toast(msg) {
  if (!msg) return;
  const box = $("toasts");
  if (!box) return;
  for (const child of box.children) {
    if (child.textContent === msg) return;
  }
  const item = el("div", "toast", msg);
  box.append(item);
  while (box.children.length > 3) box.firstChild.remove();
  setTimeout(() => {
    item.classList.add("out");
    setTimeout(() => item.remove(), 180);
  }, 4200);
}

function toastEach(msgs, many) {
  if (msgs.length > 2) toast(many);
  else msgs.forEach(toast);
}

function holding() {
  return phase !== "up";
}

function dotClass(d) {
  if (d.blocked) return "r";
  if (holding() && d.vpn && d.online) return "r";
  if (d.online) return "";
  if (d.lease && d.lease !== "—" && d.lease !== "Expired") return "w";
  return "o";
}

function statusLabel(d) {
  if (d.blocked) return "Blocked";
  if (holding() && d.vpn && d.online) return "Paused";
  if (d.online) return "Online";
  if (d.lease && d.lease !== "—" && d.lease !== "Expired") return "Idle";
  return "Offline";
}

function setCell(node, text) {
  if (node && node.textContent !== text) node.textContent = text;
}

function routeCell() {
  const route = document.createElement("td");
  const sw = document.createElement("input");
  sw.className = "sw";
  sw.type = "checkbox";
  const label = el("span", "route-label");
  sw.addEventListener("change", async () => {
    const tr = sw.closest("tr");
    const on = sw.checked;
    const name = tr.querySelector(".name").textContent;
    tr.dataset.busy = "1";
    busy = true;
    label.textContent = on ? "Mullvad" : "Direct";
    try {
      await api("/api/device/vpn", { ip: tr.querySelector(".ip").textContent, enabled: on });
      toast(on ? name + " goes through Mullvad" : name + " uses your normal connection");
      await refresh();
    } catch (err) {
      sw.checked = !on;
      label.textContent = sw.checked ? "Mullvad" : "Direct";
      toast(err.message);
    } finally {
      delete tr.dataset.busy;
      busy = false;
      if (data) renderDevices();
    }
  });
  route.append(sw, label);
  return route;
}

function paintActions(tr, d) {
  const sig = (d.source === "wifi" ? (d.blocked ? "b1" : "b0") : "x") + (d.reserved ? "r" : "");
  if (tr.dataset.actions === sig) return;
  tr.dataset.actions = sig;
  const td = tr.querySelector(".act");
  td.replaceChildren();
  const actions = el("div", "row-actions");
  if (d.source === "wifi") {
    const b = el("button", d.blocked ? "btn mini" : "btn o mini", d.blocked ? "Unblock" : "Block");
    b.type = "button";
    b.addEventListener("click", async () => {
      busy = true;
      try {
        await api("/api/device/block", { mac: d.mac, blocked: !d.blocked });
        toast(d.blocked ? "Unblocked " + d.mac : "Blocked " + d.mac);
        await refresh();
      } catch (err) {
        toast(err.message);
      } finally {
        busy = false;
        if (data) renderDevices();
      }
    });
    actions.append(b);
  }
  if (d.reserved) {
    const b = el("button", "btn o mini", "Forget");
    b.type = "button";
    b.addEventListener("click", async () => {
      busy = true;
      try {
        await api("/api/reservation/delete", { mac: d.mac });
        toast("Forgot " + d.mac);
        await refresh();
      } catch (err) {
        toast(err.message);
      } finally {
        busy = false;
        if (data) renderDevices();
      }
    });
    actions.append(b);
  }
  if (actions.childNodes.length) td.append(actions);
}

function paintDevice(tr, d) {
  setCell(tr.querySelector(".name"), d.name);
  setCell(tr.querySelector(".ip"), d.ip);
  setCell(tr.querySelector(".mac"), d.mac);
  setCell(tr.querySelector(".use"), d.usage || "—");
  setCell(tr.querySelector(".lease"), d.lease || "—");
  if (tr.dataset.source !== d.source) {
    tr.dataset.source = d.source;
    tr.children[1].replaceWith(linkCell(d.source));
  }
  const sw = tr.querySelector("input.sw");
  const label = tr.querySelector(".route-label");
  if (document.activeElement !== sw && tr.dataset.busy !== "1") {
    sw.checked = !!d.vpn;
    label.textContent = d.vpn ? "Mullvad" : "Direct";
    sw.setAttribute("aria-label", (d.vpn ? "Mullvad" : "Direct") + " for " + d.name);
  }
  const stSig = dotClass(d) + "|" + statusLabel(d);
  if (tr.dataset.status !== stSig) {
    tr.dataset.status = stSig;
    const status = tr.querySelector(".status");
    const st = el("span", "st");
    st.append(el("i", "dot " + dotClass(d)), document.createTextNode(statusLabel(d)));
    status.replaceChildren(st);
  }
  paintActions(tr, d);
}

function deviceRow(d) {
  const tr = document.createElement("tr");
  tr.dataset.mac = d.mac;
  tr.dataset.source = d.source;
  tr.append(el("td", "name"), linkCell(d.source), el("td", "mono ip"), el("td", "mono mac"), el("td", "mono use"), el("td", "mono lease"), routeCell(), el("td", "status"), el("td", "act"));
  paintDevice(tr, d);
  return tr;
}

function renderDevices() {
  const q = ($("q").value || "").toLowerCase();
  const body = $("rows");
  const list = (data.devices || []).filter((d) => d.online && (d.name + " " + d.ip + " " + d.mac).toLowerCase().includes(q));
  if (!list.length) {
    body.replaceChildren();
    const tr = document.createElement("tr");
    const connected = (data.devices || []).some((d) => d.online);
    const td = el("td", "empty", connected ? "No matches." : "Nobody is connected right now.");
    td.colSpan = 9;
    tr.append(td);
    body.append(tr);
    return;
  }
  const keep = new Set(list.map((d) => d.mac));
  for (const tr of [...body.children]) {
    if (!keep.has(tr.dataset.mac)) tr.remove();
  }
  list.forEach((d, i) => {
    let tr = [...body.children].find((n) => n.dataset.mac === d.mac);
    if (!tr) {
      tr = deviceRow(d);
    } else {
      paintDevice(tr, d);
    }
    if (body.children[i] !== tr) body.insertBefore(tr, body.children[i] || null);
  });
}

function linkCell(source) {
  const td = document.createElement("td");
  const wifi = source === "wifi";
  const wrap = el("span", "link");
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
  use.setAttribute("href", wifi ? "#i-wifi" : "#i-eth");
  svg.append(use);
  wrap.append(svg, document.createTextNode(wifi ? "Wi-Fi" : "Ethernet"));
  td.append(wrap);
  return td;
}

function setText(id, value) {
  const n = $(id);
  const next = value || "—";
  if (n.textContent !== next) n.textContent = next;
}

// syncControl copies a server value into a field unless the person has edited it.
// A refresh must not put the band back after they chose the other one.
function syncControl(el, value) {
  if (!el) return;
  const current = el.dataset.server;
  if (document.activeElement !== el && (current == null || el.value === current)) el.value = value;
  el.dataset.server = value;
}

function syncCheck(el, on) {
  if (!el || el.dataset.pending) return;
  const current = el.dataset.server;
  const shown = el.checked ? "1" : "0";
  if (document.activeElement !== el && (current == null || shown === current)) el.checked = !!on;
  el.dataset.server = on ? "1" : "0";
}

function settle() {
  const m = (data && data.mullvad) || {};
  if (tunnelWait && Date.now() - tunnelWait.at > 25000) {
    const want = tunnelWait.want;
    tunnelWait = null;
    toast(want === "off" ? "The tunnel did not disconnect" : "The tunnel did not connect");
  }
  if (tunnelWait && tunnelWait.want === "off" && !m.connected && !m.reconnecting) tunnelWait = null;
  if (tunnelWait && tunnelWait.want === "on" && m.connected) tunnelWait = null;
  if (tunnelWait && tunnelWait.want === "off") phase = "disconnecting";
  else if (tunnelWait && tunnelWait.want === "on") phase = "connecting";
  else if (m.connected) phase = "up";
  else if (m.reconnecting) phase = "reconnecting";
  else phase = "down";
}

function render() {
  settle();
  if (data && data.wifi) {
    const bandValue = data.wifi.band || (data.wifi.channel <= 14 ? "2.4" : "5");
    const bandLabel = bandValue === "2.4" ? "2.4 GHz" : "5 GHz";
    const copy = $("ap-copy");
    if (copy) copy.textContent = data.wifi.ssid + " is on " + bandLabel + ", channel " + data.wifi.channel + ".";
    syncControl($("ssid"), data.wifi.ssid);
    syncControl($("band"), bandValue);
  }
  const look = phases[phase];
  const live = $("live");
  live.querySelector("i").className = look.dot;
  live.querySelector("span").textContent = look.live;
  const online = (data.devices || []).filter((d) => d.online);
  const via = online.filter((d) => d.vpn).length;
  setText("stat-online", String(data.online));
  setText("stat-mullvad", String(via));
  setText("stat-mullvad-label", look.via);
  setText("stat-direct", String(online.filter((d) => !d.vpn).length));
  const pct = data.pool_size ? Math.round((data.leases_used / data.pool_size) * 100) : 0;
  setText("pool-label", data.dhcp_enabled ? "Address pool · " + pct + "% used" : "Address pool · off");
  $("pool-bar").style.width = (data.dhcp_enabled ? pct : 0) + "%";
  syncCheck($("dhcp-sw"), !!data.dhcp_enabled);
  const w = data.pools.wifi, l = data.pools.lan;
  setText("wifi-range", w.start + " – " + w.end);
  setText("wifi-gw", w.gateway);
  setText("lan-range", l.start + " – " + l.end);
  setText("lan-gw", l.gateway);
  setText("dns", data.dns.tunnel);
  setText("lease", w.lease);
  setText("vpn-state", look.state);
  setText("vpn-relay", data.mullvad.relay);
  setText("vpn-loc", data.mullvad.location);
  setText("vpn-ip", data.mullvad.exit_ip);
  setText("ov-relay", phase === "up" ? data.mullvad.relay : (phase === "down" ? "Not connected" : look.state));
  setText("ov-loc", data.mullvad.location);
  setText("ov-exit", data.mullvad.exit_ip);
  setText("ov-leases", data.leases_used + " of " + data.pool_size);
  setText("vpn-pin", data.mullvad.pinned || "Any country");
  const note = $("pause-note");
  if (note) note.hidden = phase === "up";
  syncCheck($("guest-sw"), !!(data.guest && data.guest.enabled));
  if (data.guest) syncControl($("guest-ssid"), data.guest.ssid || "");
  const btn = $("vpn-btn");
  const pending = phase === "connecting" || phase === "disconnecting";
  btn.disabled = pending;
  btn.setAttribute("aria-busy", pending ? "true" : "false");
  btn.textContent = phase === "up" ? "Disconnect" : (phase === "disconnecting" ? "Disconnecting" : (phase === "connecting" ? "Connecting" : "Connect"));
  $("foot").textContent = "YumPi · " + data.model + " · up " + data.uptime;
  renderDevices();
}

function announce(prev, next) {
  const a = prev.mullvad || {};
  const b = next.mullvad || {};
  if (!a.connected && b.connected) toast(b.location ? "Tunnel is up · " + b.location : "Tunnel is up");
  else if (a.connected && !b.connected && b.reconnecting) toast("Bringing the tunnel back");
  else if (a.connected && !b.connected) toast("Tunnel is off");
  else if (!a.reconnecting && b.reconnecting && !(tunnelWait && tunnelWait.want === "on")) toast("Bringing the tunnel back");

  const before = new Map();
  const after = new Map();
  for (const d of prev.devices || []) if (d.online) before.set(d.mac, d);
  for (const d of next.devices || []) if (d.online) after.set(d.mac, d);
  const joined = [];
  const left = [];
  for (const [mac, d] of after) if (!before.has(mac)) joined.push(d.name || mac);
  for (const [mac, d] of before) if (!after.has(mac)) left.push(d.name || mac);
  toastEach(joined.map((name) => name + " joined"), joined.length + " devices joined");
  toastEach(left.map((name) => name + " left"), left.length + " devices left");
}

function applyStatus(next) {
  const prev = data;
  data = next;
  if (primed && prev) announce(prev, next);
  primed = true;
  render();
}

async function refresh() {
  applyStatus(await api("/api/status"));
}

function stopLive() {
  if (source) {
    source.onerror = null;
    source.close();
    source = null;
  }
  if (poll) {
    clearInterval(poll);
    poll = 0;
  }
}

function ensurePoll() {
  if (poll || $("app").hidden) return;
  poll = setInterval(() => { refresh().catch(() => {}); }, 5000);
}

// The stream is the normal path. Polling covers a browser that cannot hold it.
function startLive() {
  stopLive();
  if (!window.EventSource) {
    ensurePoll();
    return;
  }
  source = new EventSource("/api/events");
  source.addEventListener("status", (ev) => {
    let next = null;
    try { next = JSON.parse(ev.data); } catch { return; }
    if (poll) {
      clearInterval(poll);
      poll = 0;
    }
    applyStatus(next);
  });
  source.onerror = () => {
    if (!source) return;
    ensurePoll();
    refresh().catch(() => {});
  };
}

function fillCities() {
  const code = $("country").value;
  const city = $("city");
  city.replaceChildren();
  city.append(new Option("Any city", ""));
  const found = relays.find((c) => c.code === code);
  if (!found) return;
  for (const c of found.cities || []) {
    if (!c.name || !c.code) continue;
    city.append(new Option(c.name, c.code));
  }
}

async function loadRelays() {
  try {
    const payload = await api("/api/relays");
    relays = payload.countries || [];
    const country = $("country");
    country.replaceChildren();
    for (const c of relays) country.append(new Option(c.name, c.code));
    const pin = ((data && data.mullvad && data.mullvad.pinned) || "").trim().split(/\s+/);
    const pinned = relays.find((c) => c.code === pin[0]);
    const us = relays.find((c) => c.code === "us");
    if (pinned) country.value = pinned.code;
    else if (us) country.value = "us";
    fillCities();
    if (pinned && pin[1]) $("city").value = pin[1];
  } catch (err) {
    $("vpn-err").textContent = err.message;
  }
}

$("login-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("login-err").textContent = "";
  try {
    await api("/api/login", { password: new FormData(ev.target).get("password") });
    showApp();
    await refresh();
    loadRelays();
    startLive();
  } catch (err) {
    $("login-err").textContent = err.message;
  }
});

$("signout").addEventListener("click", async () => {
  try { await api("/api/logout", {}); } catch { /* already signed out */ }
  showLogin();
});

$("q").addEventListener("input", () => { if (data) renderDevices(); });

const pages = ["overview", "devices", "dhcp", "settings"];

function showPage() {
  const raw = location.hash.replace("#", "");
  const name = pages.includes(raw) ? raw : "overview";
  for (const p of pages) {
    const node = $("page-" + p);
    if (node) node.hidden = p !== name;
  }
  document.querySelectorAll("[data-nav]").forEach((n) => {
    n.classList.toggle("on", n.dataset.nav === name);
  });
}

window.addEventListener("hashchange", showPage);
showPage();

$("dhcp-sw").addEventListener("change", async () => {
  const input = $("dhcp-sw");
  const on = input.checked;
  input.dataset.pending = "1";
  try {
    await api("/api/dhcp", { enabled: on });
    toast(on ? "DHCP is on" : "DHCP is off");
    await refresh();
  } catch (err) {
    input.checked = !on;
    toast(err.message);
  } finally {
    delete input.dataset.pending;
    if (data) render();
  }
});

$("reserve").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("reserve-err").textContent = "";
  const f = new FormData(ev.target);
  try {
    await api("/api/reservation", { mac: f.get("mac"), ip: f.get("ip"), name: f.get("name") });
    ev.target.reset();
    toast("Reservation saved");
    await refresh();
  } catch (err) {
    $("reserve-err").textContent = err.message;
  }
});

async function useLocation() {
  const country = $("country").value;
  const city = $("city").value;
  if (!country) throw new Error("Choose a country.");
  const location = city ? country + " " + city : country;
  await api("/api/mullvad", { action: "location", location });
  return location;
}

$("vpn-btn").addEventListener("click", async () => {
  if ($("vpn-btn").disabled) return;
  $("vpn-err").textContent = "";
  try {
    if (data && data.mullvad.connected) {
      tunnelWait = { want: "off", at: Date.now() };
      render();
      await api("/api/mullvad", { action: "disconnect" });
    } else if ($("country").value) {
      tunnelWait = { want: "on", at: Date.now() };
      render();
      await useLocation();
    } else {
      tunnelWait = { want: "on", at: Date.now() };
      render();
      await api("/api/mullvad", { action: "connect" });
    }
    refresh().catch(() => {});
  } catch (err) {
    tunnelWait = null;
    render();
    $("vpn-err").textContent = err.message;
  }
});

$("country").addEventListener("change", fillCities);

$("unpin-btn").addEventListener("click", async () => {
  $("vpn-err").textContent = "";
  try {
    await api("/api/mullvad", { action: "unpin" });
    toast("Using any country");
    refresh().catch(() => {});
  } catch (err) {
    $("vpn-err").textContent = err.message;
  }
});

$("guest-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("guest-err").textContent = "";
  const f = new FormData(ev.target);
  try {
    await api("/api/guest", { enabled: $("guest-sw").checked, ssid: f.get("ssid"), passphrase: f.get("passphrase") });
    ev.target.querySelector("[name=passphrase]").value = "";
    toast($("guest-sw").checked ? "Guest Wi-Fi is on" : "Guest Wi-Fi is off");
    await refresh();
  } catch (err) {
    $("guest-err").textContent = err.message;
  }
});

$("password-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("password-err").textContent = "";
  const f = new FormData(ev.target);
  try {
    await api("/api/password", { current: f.get("current"), next: f.get("next") });
    ev.target.reset();
    toast("Dashboard password changed");
  } catch (err) {
    $("password-err").textContent = err.message;
  }
});

$("wifi-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("wifi-err").textContent = "";
  const f = new FormData(ev.target);
  try {
    const band = $("band").value;
    const moving = data && data.wifi && band !== (data.wifi.band || (data.wifi.channel <= 14 ? "2.4" : "5"));
    if (moving) toast(band === "2.4" ? "Switching to 2.4 GHz. Wi-Fi will drop, then reconnect." : "Switching to 5 GHz. Wi-Fi will drop, then reconnect.");
    await api("/api/wifi", { ssid: f.get("ssid"), passphrase: f.get("passphrase"), band });
    ev.target.querySelector("[name=passphrase]").value = "";
    if (!moving) toast(band === "2.4" ? "Wi-Fi is already on 2.4 GHz" : "Wi-Fi is already on 5 GHz");
    await refresh();
  } catch (err) {
    $("wifi-err").textContent = err.message;
  }
});

refresh().then(() => {
  showApp();
  loadRelays();
  startLive();
}).catch((err) => {
  if (err.message === "Sign in.") return;
  $("boot").textContent = err.message;
});
