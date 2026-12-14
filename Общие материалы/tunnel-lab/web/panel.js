"use strict";

const byId = id => document.getElementById(id);
let token = "";
let viewer = false;

async function api(path, method = "GET", data = null) {
  const headers = {"Content-Type": "application/json"};
  if (token) headers.Authorization = "Bearer " + token;
  if (method === "POST" && path !== "login") headers["Idempotency-Key"] = crypto.randomUUID();
  const response = await fetch("/api/v1/" + path, {method, headers, body: data && JSON.stringify(data)});
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error);
  return payload;
}

function table(target, columns, rows) {
  const grid = document.createElement("table");
  const head = grid.createTHead().insertRow();
  for (const column of columns) {
    const cell = document.createElement("th");
    cell.scope = "col";
    cell.textContent = column;
    head.append(cell);
  }
  const body = grid.createTBody();
  for (const row of rows) {
    const tr = body.insertRow();
    for (const item of row) {
      const td = tr.insertCell();
      if (item instanceof Node) td.append(item);
      else td.textContent = item ?? "—";
    }
  }
  byId(target).replaceChildren(grid);
}

function action(label, run) {
  const button = document.createElement("button");
  button.textContent = label;
  button.addEventListener("click", async () => {
    try { await run(); byId("error").textContent = ""; }
    catch (error) { byId("error").textContent = error.message; }
  });
  return button;
}

async function refresh() {
  const [users, devices, nodes, policies, usage, audit] = await Promise.all(
    ["users", "devices", "nodes", "policies", "usage", "audit"].map(x => api(x))
  );
  const owner = byId("device").elements.user_id;
  const selected = owner.value;
  owner.replaceChildren(...users.map(x => new Option(x.name, x.id)));
  if (users.some(x => String(x.id) === selected)) owner.value = selected;
  table("users", ["ID", "Имя"], users.map(x => [x.id, x.name]));
  table("nodes", ["ID", "Нода", "Последний опрос UTC"], nodes.map(x => [x.id, x.name, x.seen]));
  table("devices", ["ID", "Владелец", "Протокол", "Цель", "На ноде", "Действия"], devices.map(x => {
    const actions = document.createElement("div");
    if (!viewer && x.desired === "active") actions.append(action("Отозвать", async () => {
      await api("devices/" + x.id + "/revoke", "POST", {});
      byId("credential").hidden = true;
      byId("credential").textContent = "";
      await refresh();
    }));
    if (!viewer && x.desired === "blocked") actions.append(action("Восстановить", async () => {
      await api("devices/" + x.id + "/restore", "POST", {});
      await refresh();
    }));
    if (!viewer && x.desired === "active") actions.append(action("Данные доступа", async () => {
      const info = await api("devices/" + x.id + "/keys");
      byId("credential").textContent = JSON.stringify(info, null, 2);
      byId("credential").hidden = false;
    }));
    return [x.id, x.user_id, x.protocol, x.desired, x.applied, actions];
  }));
  const policy = policies[0];
  const edit = byId("policy");
  for (const field of ["max_devices", "daily_bytes"]) {
    if (!edit.elements[field].matches(":focus") && edit.elements[field].dataset.edited !== "yes") {
      edit.elements[field].value = policy[field];
    }
  }
  table("usage", ["Устройство", "День UTC", "Байты", "Доля лимита"], usage.map(x => {
    const bar = document.createElement("progress");
    bar.max = policy.daily_bytes;
    bar.value = x.bytes;
    bar.setAttribute("aria-label", "Трафик устройства " + x.device_id);
    return [x.device_id, x.day, x.bytes, bar];
  }));
  table("audit", ["Время UTC", "Роль", "Действие", "Объект"],
    audit.slice(-30).reverse().map(x => [x.time, x.actor, x.action, x.target]));
}

function bind(id, method, handler) {
  byId(id).addEventListener("submit", async event => {
    event.preventDefault();
    try {
      await handler(Object.fromEntries(new FormData(event.currentTarget)), method);
      byId("error").textContent = "";
    } catch (error) {
      byId("error").textContent = error.message;
    }
  });
}

function updateMaterial() {
  const vless = byId("device").elements.protocol.value === "vless";
  byId("publicLabel").hidden = vless;
  byId("device").elements.public_material.disabled = vless;
}

byId("device").elements.protocol.addEventListener("change", updateMaterial);
byId("logout").addEventListener("click", () => location.reload());
byId("policy").addEventListener("input", event => event.target.dataset.edited = "yes");

bind("login", "POST", async data => {
  token = (await api("login", "POST", data)).token;
  viewer = data.username === "viewer";
  byId("login").reset();
  byId("login").hidden = true;
  byId("panel").hidden = false;
  byId("logout").hidden = false;
  for (const id of ["user", "device"]) byId(id).hidden = viewer;
  for (const input of byId("policy").elements) input.disabled = viewer;
  updateMaterial();
  await refresh();
});
bind("user", "POST", async data => {
  await api("users", "POST", data);
  byId("user").reset();
  await refresh();
});
bind("device", "POST", async data => {
  data.user_id = Number(data.user_id);
  await api("devices", "POST", data);
  await refresh();
});
bind("policy", "PUT", async data => {
  await api("policies", "PUT", Object.fromEntries(Object.entries(data).map(([k, v]) => [k, Number(v)])));
  for (const input of byId("policy").elements) delete input.dataset.edited;
  await refresh();
});
setInterval(() => {
  if (token) refresh().catch(error => byId("error").textContent = error.message);
}, 4000);